// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT
use crate::common::{
    config, constants,
    error::{BpfErrorType, Error},
    logger,
    result::Result,
};
use crate::redirector::shared_ebpf::linux_types::{
    alert_only_event, destination_entry, sock_addr_audit_entry, sock_addr_audit_key,
    sock_addr_skip_process_entry, AuditMapKey, ALERT_ONLY_MAP_NAME, AUDIT_MAP_NAME,
    CONFIG_MAP_NAME, GPA_CONFIG_LOCAL_IP_BIND_MONITOR_ONLY, POLICY_MAP_NAME, SKIP_PROCESS_MAP_NAME,
};
use crate::redirector::{ip_to_string, AlertOnlyEntry, AuditEntry};
use crate::shared_state::redirector_wrapper::RedirectorSharedState;
use aya::programs::{CgroupSockAddr, KProbe};
use aya::{
    maps::{HashMap, MapData, MapError, RingBuf},
    programs::CgroupAttachMode,
};
use aya::{Btf, Ebpf, EbpfLoader};
use proxy_agent_shared::telemetry::event_logger;
use proxy_agent_shared::{logger::LoggerLevel, misc_helpers};
use std::convert::TryFrom;
use std::path::PathBuf;

#[cfg_attr(test, derive(Default))]
pub struct BpfObject {
    ebpf: Option<Ebpf>,
    event_runtime: super::EventTaskRuntime,
}

/// Linux audit_map value: the shared 28-byte audit entry followed by the executable
/// identity captured in-kernel (device, inode low/high, valid flag).
/// Mirrors `struct gpa_linux_audit_event` in linux-ebpf/socket.h.
pub type LinuxAuditMapValue = [u32; 11];

fn linux_audit_entry_from_array(value: LinuxAuditMapValue) -> AuditEntry {
    let mut base = [0u32; 7];
    base.copy_from_slice(&value[..7]);
    let mut entry = sock_addr_audit_entry::from_array(base).to_audit_entry();
    entry.executable_device = u64::from(value[7]);
    entry.executable_inode = u64::from(value[8]) | (u64::from(value[9]) << 32);
    entry.executable_identity_valid = value[10] != 0;
    entry
}

/// Returns whether an entry was removed; an already absent policy is successful.
fn check_policy_map_delete_result(
    result: std::result::Result<(), MapError>,
) -> std::result::Result<bool, MapError> {
    match result {
        Ok(()) => Ok(true),
        // Aya 0.14 HashMap::remove wraps a missing key in SyscallError, not KeyNotFound.
        Err(MapError::SyscallError(ref error))
            if error.io_error.raw_os_error() == Some(libc::ENOENT) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

// BpfObject is a wrapper around Bpf object to interact with Linux eBPF programs and maps
impl BpfObject {
    pub fn new(ebpf: Ebpf) -> Self {
        BpfObject {
            ebpf: Some(ebpf),
            event_runtime: super::EventTaskRuntime::default(),
        }
    }

    fn ebpf(&self) -> Result<&Ebpf> {
        self.ebpf
            .as_ref()
            .ok_or(Error::Bpf(BpfErrorType::NullBpfObject))
    }

    fn ebpf_mut(&mut self) -> Result<&mut Ebpf> {
        self.ebpf
            .as_mut()
            .ok_or(Error::Bpf(BpfErrorType::NullBpfObject))
    }

    pub(crate) fn event_runtime_mut(&mut self) -> &mut super::EventTaskRuntime {
        &mut self.event_runtime
    }

    fn take_resources(&mut self) -> (Option<Ebpf>, super::EventTaskRuntime) {
        (self.ebpf.take(), std::mem::take(&mut self.event_runtime))
    }

    pub fn from_ebpf_file(bpf_file_path: &PathBuf) -> Result<BpfObject> {
        if !bpf_file_path.exists() || !bpf_file_path.is_file() {
            return Err(Error::Bpf(BpfErrorType::LoadBpfApi(
                misc_helpers::path_to_string(bpf_file_path),
                "File does not exist".to_string(),
            )));
        }

        match EbpfLoader::new()
            // load the BTF data from /sys/kernel/btf/vmlinux
            .btf(Btf::from_sys_fs().ok().as_ref())
            // finally load the code
            .load_file(bpf_file_path)
        {
            Ok(bpf) => Ok(BpfObject::new(bpf)),
            Err(err) => Err(Error::Bpf(BpfErrorType::LoadBpfApi(
                misc_helpers::path_to_string(bpf_file_path),
                err.to_string(),
            ))),
        }
    }

    pub fn update_skip_process_map(&mut self, pid: u32) -> Result<()> {
        let skip_process_map_name = SKIP_PROCESS_MAP_NAME;
        match self.ebpf_mut()?.map_mut(skip_process_map_name) {
            Some(map) => match HashMap::<&mut MapData, [u32; 1], [u32; 1]>::try_from(map) {
                Ok(mut skip_process_map) => {
                    let key = sock_addr_skip_process_entry::from_pid(pid);
                    let value = sock_addr_skip_process_entry::from_pid(pid);
                    match skip_process_map.insert(key.as_array(), value.as_array(), 0) {
                        Ok(_) => logger::write(format!("skip_process_map updated with {pid}")),
                        Err(err) => {
                            return Err(Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                                skip_process_map_name.to_string(),
                                format!("insert pid: {pid}"),
                                err.to_string(),
                            )));
                        }
                    }
                }
                Err(err) => {
                    return Err(Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                        skip_process_map_name.to_string(),
                        err.to_string(),
                    )));
                }
            },
            None => {
                return Err(Error::Bpf(BpfErrorType::GetBpfMap(
                    skip_process_map_name.to_string(),
                    "Map does not exist".to_string(),
                )));
            }
        }
        Ok(())
    }

    pub fn update_local_ip_bind_monitor_only(&mut self, enabled: bool) -> Result<()> {
        let config_map_name = CONFIG_MAP_NAME;
        match self.ebpf_mut()?.map_mut(config_map_name) {
            Some(map) => match HashMap::<&mut MapData, u32, [u32; 1]>::try_from(map) {
                Ok(mut config_map) => config_map
                    .insert(
                        GPA_CONFIG_LOCAL_IP_BIND_MONITOR_ONLY,
                        [u32::from(enabled)],
                        0,
                    )
                    .map_err(|err| {
                        Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                            config_map_name.to_string(),
                            "localIPBindMonitorOnly".to_string(),
                            err.to_string(),
                        ))
                    })?,
                Err(err) => {
                    return Err(Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                        config_map_name.to_string(),
                        err.to_string(),
                    )));
                }
            },
            None => {
                return Err(Error::Bpf(BpfErrorType::GetBpfMap(
                    config_map_name.to_string(),
                    "Map does not exist".to_string(),
                )));
            }
        }
        Ok(())
    }

    pub fn update_policy_elem_bpf_map(
        &mut self,
        endpoint_name: &str,
        local_port: u16,
        dest_ipv4: u32,
        dest_port: u16,
    ) -> Result<()> {
        let policy_map_name = POLICY_MAP_NAME;
        match self.ebpf_mut()?.map_mut(policy_map_name) {
            Some(map) => match HashMap::<&mut MapData, [u32; 6], [u32; 6]>::try_from(map) {
                Ok(mut policy_map) => {
                    let local_ip = super::string_to_ip(constants::PROXY_AGENT_IP);
                    let key = destination_entry::from_ipv4(dest_ipv4, dest_port);
                    let value = destination_entry::from_ipv4(local_ip, local_port);
                    match policy_map.insert(key.as_array(), value.as_array(), 0) {
                        Ok(_) => {
                            logger::write(format!("policy_map updated for {endpoint_name}"));
                        }
                        Err(err) => {
                            return Err(Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                                policy_map_name.to_string(),
                                endpoint_name.to_string(),
                                err.to_string(),
                            )));
                        }
                    }
                }
                Err(err) => {
                    return Err(Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                        policy_map_name.to_string(),
                        err.to_string(),
                    )));
                }
            },
            None => {
                return Err(Error::Bpf(BpfErrorType::GetBpfMap(
                    policy_map_name.to_string(),
                    "Map does not exist".to_string(),
                )));
            }
        }
        Ok(())
    }

    pub fn attach_cgroup_program(&mut self, cgroup2_root_path: PathBuf) -> Result<()> {
        self.attach_cgroup_program_by_name(cgroup2_root_path.clone(), "connect4")?;
        self.attach_cgroup_program_by_name(cgroup2_root_path, "connect6")
    }

    fn attach_cgroup_program_by_name(
        &mut self,
        cgroup2_root_path: PathBuf,
        program_name: &str,
    ) -> Result<()> {
        match std::fs::File::open(cgroup2_root_path.clone()) {
            Ok(cgroup) => match self.ebpf_mut()?.program_mut(program_name) {
                Some(program) => match program.try_into() {
                    Ok(p) => {
                        let program: &mut CgroupSockAddr = p;
                        match program.load() {
                            Ok(_) => logger::write(format!("{program_name} program loaded.")),
                            Err(err) => {
                                return Err(Error::Bpf(BpfErrorType::LoadBpfProgram(
                                    program_name.to_string(),
                                    err.to_string(),
                                )));
                            }
                        }
                        match program.attach(cgroup, CgroupAttachMode::Single) {
                            Ok(link_id) => {
                                logger::write(format!(
                                    "connect4 program attached with id {link_id:?}."
                                ));
                            }
                            Err(err) => {
                                return Err(Error::Bpf(BpfErrorType::AttachBpfProgram(
                                    program_name.to_string(),
                                    err.to_string(),
                                )));
                            }
                        }
                    }
                    Err(err) => {
                        return Err(Error::Bpf(BpfErrorType::ConvertBpfProgram(
                            "CgroupSockAddr".to_string(),
                            err.to_string(),
                        )));
                    }
                },
                None => {
                    return Err(Error::Bpf(BpfErrorType::GetBpfProgram(
                        program_name.to_string(),
                        "Program does not exist".to_string(),
                    )));
                }
            },
            Err(err) => {
                return Err(Error::Bpf(BpfErrorType::OpenCgroup(
                    cgroup2_root_path.display().to_string(),
                    err.to_string(),
                )));
            }
        }

        Ok(())
    }

    pub fn attach_kprobe_program(&mut self) -> Result<()> {
        let program_name = "tcp_connect_probe";
        match self.ebpf_mut()?.program_mut(program_name) {
            Some(program) => match program.try_into() {
                Ok(p) => {
                    let program: &mut KProbe = p;
                    match program.load() {
                        Ok(_) => logger::write(format!("{program_name} program loaded.")),
                        Err(err) => {
                            return Err(Error::Bpf(BpfErrorType::LoadBpfProgram(
                                program_name.to_string(),
                                err.to_string(),
                            )));
                        }
                    }
                    match program.attach("tcp_connect", 0) {
                        Ok(link_id) => {
                            logger::write(format!(
                                "{program_name} program attached with id {link_id:?}."
                            ));
                        }
                        Err(err) => {
                            return Err(Error::Bpf(BpfErrorType::AttachBpfProgram(
                                program_name.to_string(),
                                err.to_string(),
                            )));
                        }
                    }
                }
                Err(err) => {
                    return Err(Error::Bpf(BpfErrorType::ConvertBpfProgram(
                        "KProbe".to_string(),
                        err.to_string(),
                    )));
                }
            },
            None => {
                return Err(Error::Bpf(BpfErrorType::GetBpfProgram(
                    program_name.to_string(),
                    "Program does not exist".to_string(),
                )));
            }
        }
        Ok(())
    }

    pub fn lookup_audit(&self, peer: &std::net::SocketAddr) -> Result<AuditEntry> {
        let audit_map_name = AUDIT_MAP_NAME;
        match self.ebpf()?.map(audit_map_name) {
            Some(map) => {
                match HashMap::<&MapData, AuditMapKey, LinuxAuditMapValue>::try_from(map) {
                    Ok(audit_map) => {
                        let key = sock_addr_audit_key::from_peer(peer)?;
                        match audit_map.get(&key.as_array(), 0) {
                            Ok(value) => Ok(linux_audit_entry_from_array(value)),
                            Err(err) => Err(Error::Bpf(BpfErrorType::MapLookupElem(
                                audit_map_name.to_string(),
                                peer.to_string(),
                                err.to_string(),
                            ))),
                        }
                    }
                    Err(err) => Err(Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                        audit_map_name.to_string(),
                        err.to_string(),
                    ))),
                }
            }
            None => Err(Error::Bpf(BpfErrorType::GetBpfMap(
                audit_map_name.to_string(),
                "Map does not exist".to_string(),
            ))),
        }
    }

    pub fn update_redirect_policy(
        &mut self,
        dest_ipv4: u32,
        dest_port: u16,
        local_port: u16,
        redirect: bool,
    ) -> bool {
        let policy_map_name = POLICY_MAP_NAME;
        let Ok(ebpf) = self.ebpf_mut() else {
            return false;
        };
        match ebpf.map_mut(policy_map_name) {
            Some(map) => match HashMap::<&mut MapData, [u32; 6], [u32; 6]>::try_from(map) {
                Ok(mut policy_map) => {
                    let key = destination_entry::from_ipv4(dest_ipv4, dest_port);
                    if !redirect {
                        match check_policy_map_delete_result(policy_map.remove(&key.as_array())) {
                            Ok(true) => {
                                event_logger::write_event(
                                    LoggerLevel::Info,
                                    format!(
                                        "policy_map removed for destination: {}:{}",
                                        ip_to_string(dest_ipv4),
                                        dest_port
                                    ),
                                    "update_redirect_policy_internal",
                                    "redirector/linux",
                                    logger::AGENT_LOGGER_KEY,
                                );
                            }
                            Ok(false) => {}
                            Err(err) => {
                                logger::write_error(format!(
                                    "Failed to remove destination: {}:{} from policy_map with error: {err:?}",
                                    ip_to_string(dest_ipv4), dest_port
                                ));
                                return false;
                            }
                        };
                    } else {
                        let local_ip = constants::PROXY_AGENT_IP.to_string();
                        event_logger::write_event(
                            LoggerLevel::Info,
                            format!(
                                "update_redirect_policy_internal with local ip address: {}, dest_ipv4: {}, dest_port: {}, local_port: {}",
                                local_ip, ip_to_string(dest_ipv4), dest_port, local_port
                            ),
                            "update_redirect_policy_internal",
                            "redirector/linux",
                            logger::AGENT_LOGGER_KEY,
                        );
                        let local_ip: u32 = super::string_to_ip(&local_ip);
                        let value = destination_entry::from_ipv4(local_ip, local_port);
                        match policy_map.insert(key.as_array(), value.as_array(), 0) {
                            Ok(_) => {
                                event_logger::write_event(
                                    LoggerLevel::Info,
                                    format!(
                                        "policy_map updated for destination: {}:{}",
                                        ip_to_string(dest_ipv4),
                                        dest_port
                                    ),
                                    "update_redirect_policy_internal",
                                    "redirector/linux",
                                    logger::AGENT_LOGGER_KEY,
                                );
                                return true;
                            }
                            Err(err) => {
                                logger::write_error(format!("Failed to insert destination: {}:{} to policy_map with error: {}", ip_to_string(dest_ipv4), dest_port, err));
                            }
                        }
                    }
                    return true;
                }
                Err(err) => {
                    logger::write(format!(
                        "Failed to load HashMap 'policy_map' with error: {err}"
                    ));
                }
            },
            None => {
                logger::write("Failed to get map 'policy_map'.".to_string());
            }
        }

        false
    }

    pub fn remove_audit_map_entry(&mut self, peer: &std::net::SocketAddr) -> Result<()> {
        let audit_map_name = AUDIT_MAP_NAME;
        match self.ebpf_mut()?.map_mut(audit_map_name) {
            Some(map) => {
                match HashMap::<&mut MapData, AuditMapKey, LinuxAuditMapValue>::try_from(map) {
                    Ok(mut audit_map) => {
                        let key = sock_addr_audit_key::from_peer(peer)?;
                        audit_map.remove(&key.as_array()).map_err(|err| {
                            Error::Bpf(BpfErrorType::MapDeleteElem(
                                audit_map_name.to_string(),
                                peer.to_string(),
                                format!("Error: {err}"),
                            ))
                        })?;
                    }
                    Err(err) => {
                        return Err(Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                            audit_map_name.to_string(),
                            err.to_string(),
                        )));
                    }
                }
            }
            None => {
                return Err(Error::Bpf(BpfErrorType::GetBpfMap(
                    audit_map_name.to_string(),
                    "Map does not exist".to_string(),
                )));
            }
        }
        Ok(())
    }

    /// Subscribes to the alert-only events from the eBPF map.
    /// Returns a receiver channel through which `AlertOnlyEventRecord` instances are sent.
    pub fn subscribe_alert_only(
        &mut self,
        cancellation_token: tokio_util::sync::CancellationToken,
    ) -> Result<tokio::sync::mpsc::UnboundedReceiver<AlertOnlyEntry>> {
        let audit_map_name = ALERT_ONLY_MAP_NAME;
        let map = self.ebpf_mut()?.take_map(audit_map_name).ok_or_else(|| {
            Error::Bpf(BpfErrorType::GetBpfMap(
                audit_map_name.to_string(),
                "Map does not exist".to_string(),
            ))
        })?;
        let ring = RingBuf::try_from(map).map_err(|err| {
            Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                audit_map_name.to_string(),
                err.to_string(),
            ))
        })?;
        let mut async_ring = tokio::io::unix::AsyncFd::new(ring).map_err(|err| {
            Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                audit_map_name.to_string(),
                err.to_string(),
            ))
        })?;
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let event_reader_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancellation_token.cancelled() => return,
                    readiness = async_ring.readable_mut() => {
                        let Ok(mut guard) = readiness else { return; };
                        while let Some(item) = guard.get_inner_mut().next() {
                            match alert_only_event::from_bytes(&item) {
                                Ok(event) => {
                                    let record = AlertOnlyEntry  {
                                        audit_entry: event.to_audit_entry(),
                                        kernel_timestamp_ns: event.kernel_timestamp_ns,
                                        timestamp_utc_ns: proxy_agent_shared::misc_helpers::get_date_time_unix_nano(),
                                        local_ip_address: event.local_ip_address,
                                    };
                                    if sender.send(record).is_err() {
                                        return;
                                    }
                                }
                                Err(err) => logger::write_warning(format!(
                                    "Failed to decode eBPF alert-only event: {err}"
                                )),
                            }
                        }
                        guard.clear_ready();
                    }
                }
            }
        });
        self.event_runtime.add_task(event_reader_task);
        Ok(receiver)
    }
}

// Redirector implementation for Linux platform
impl super::Redirector {
    pub fn load_bpf_object(&self) -> Result<BpfObject> {
        BpfObject::from_ebpf_file(&super::get_ebpf_file_path())
    }

    pub fn attach_bpf_prog(&self, bpf_object: &mut BpfObject) -> Result<()> {
        bpf_object.attach_kprobe_program()?;

        let cgroup2_path = match proxy_agent_shared::linux::get_cgroup2_mount_path() {
            Ok(path) => {
                logger::write(format!(
                    "Got cgroup2 mount path: '{}'",
                    misc_helpers::path_to_string(&path)
                ));
                path
            }
            Err(e) => {
                event_logger::write_event(
                    LoggerLevel::Warn,
                    format!("Failed to get the cgroup2 mount path {e}, fallback to use the cgroup2 path from config file."),
                    "start",
                    "redirector/linux",
                    logger::AGENT_LOGGER_KEY,
                );
                config::get_cgroup_root()
            }
        };
        if let Err(e) = bpf_object.attach_cgroup_program(cgroup2_path) {
            let message = format!("Failed to attach cgroup program for redirection. {e}");
            event_logger::write_event(
                LoggerLevel::Warn,
                message.to_string(),
                "start",
                "redirector",
                logger::AGENT_LOGGER_KEY,
            );
            return Err(e);
        }
        Ok(())
    }
}

pub async fn close_bpf_object(redirector_shared_state: RedirectorSharedState) -> Result<()> {
    let Some(bpf_object) = redirector_shared_state.take_bpf_object().await? else {
        return Ok(());
    };

    let (ebpf, event_runtime) = {
        let mut bpf_object = bpf_object.lock().map_err(|e| {
            Error::Bpf(BpfErrorType::CloseBpfObject(format!(
                "BPF object lock is poisoned: {e}"
            )))
        })?;
        bpf_object.take_resources()
    };

    // Aya detaches managed links and closes program/map file descriptors when Ebpf is dropped.
    drop(ebpf);
    event_runtime.shutdown().await?;

    logger::write("Successfully closed Linux BPF object.".to_string());
    Ok(())
}

pub async fn update_wire_server_redirect_policy(
    redirect: bool,
    redirector_shared_state: RedirectorSharedState,
) -> bool {
    if let (Ok(Some(bpf_object)), Ok(local_port)) = (
        redirector_shared_state.get_bpf_object().await,
        redirector_shared_state.get_local_port().await,
    ) {
        return bpf_object.lock().unwrap().update_redirect_policy(
            constants::WIRE_SERVER_IP_NETWORK_BYTE_ORDER,
            constants::WIRE_SERVER_PORT,
            local_port,
            redirect,
        );
    }

    false
}

pub async fn update_imds_redirect_policy(
    redirect: bool,
    redirector_shared_state: RedirectorSharedState,
) -> bool {
    if let (Ok(Some(bpf_object)), Ok(local_port)) = (
        redirector_shared_state.get_bpf_object().await,
        redirector_shared_state.get_local_port().await,
    ) {
        return bpf_object.lock().unwrap().update_redirect_policy(
            constants::IMDS_IP_NETWORK_BYTE_ORDER,
            constants::IMDS_PORT,
            local_port,
            redirect,
        );
    }
    false
}

pub async fn update_hostga_redirect_policy(
    redirect: bool,
    redirector_shared_state: RedirectorSharedState,
) -> bool {
    if let (Ok(Some(bpf_object)), Ok(local_port)) = (
        redirector_shared_state.get_bpf_object().await,
        redirector_shared_state.get_local_port().await,
    ) {
        return bpf_object.lock().unwrap().update_redirect_policy(
            constants::GA_PLUGIN_IP_NETWORK_BYTE_ORDER,
            constants::GA_PLUGIN_PORT,
            local_port,
            redirect,
        );
    }
    false
}

#[cfg(test)]
#[cfg(feature = "test-with-root")]
mod tests {
    use super::LinuxAuditMapValue;
    use crate::common::config;
    use crate::common::constants;
    use crate::redirector::shared_ebpf::linux_types::{
        sock_addr_audit_entry, sock_addr_audit_key, AuditMapKey,
    };
    use aya::maps::HashMap;
    use proxy_agent_shared::misc_helpers;
    use std::env;

    /// Test the Linux BpfObject struct
    /// This test requires root permission and BPF capability to run
    /// This test will fail if the current user does not have root permission
    /// So far, we know some container build environments do not have BPF capability
    /// This test will skip if the current environment does not have the capability to load BPF programs
    #[tokio::test]
    async fn linux_ebpf_test() {
        let logger_key = "linux_ebpf_test";
        let mut temp_test_path = env::temp_dir();
        temp_test_path.push(logger_key);

        let mut bpf_file_path = misc_helpers::get_current_exe_dir();
        bpf_file_path.push("config::get_ebpf_program_name()");
        let bpf = super::BpfObject::from_ebpf_file(&bpf_file_path);
        assert!(
            bpf.is_err(),
            "BpfObject::from_ebpf_file should return error from invalid file path"
        );

        let mut bpf_file_path = misc_helpers::get_current_exe_dir();
        bpf_file_path.push(config::get_ebpf_program_name());
        let bpf = super::BpfObject::from_ebpf_file(&bpf_file_path);
        if bpf.is_err() {
            println!(
                "BpfObject::from_ebpf_file '{}' error: {}",
                bpf_file_path.display(),
                bpf.err().unwrap()
            );
            let environment = env::var("Environment")
                .unwrap_or("normal".to_string())
                .to_lowercase();
            if environment == "onebranch/cbl-mariner" {
                println!("This is known: onebranch/cbl-mariner container image does not have the BPF capability, skip this test.");
                return;
            }

            assert!(false, "BpfObject::from_ebpf_file should not return Err");
            return;
        }

        let mut bpf = bpf.unwrap();
        let result = bpf.update_skip_process_map(std::process::id());
        assert!(
            result.is_ok(),
            "update_skip_process_map should return success"
        );
        let result = bpf.update_policy_elem_bpf_map(
            "test endpoints",
            80,
            constants::GA_PLUGIN_IP_NETWORK_BYTE_ORDER,
            constants::GA_PLUGIN_PORT,
        );
        assert!(result.is_ok(), "update_policy_map should return success");

        // Do not attach the program to real cgroup2 path
        // it should fail for both attach
        let result = bpf.attach_kprobe_program();
        assert!(
            result.is_ok(),
            "attach_kprobe_program should return success"
        );
        let result = bpf.attach_cgroup_program(temp_test_path.clone());
        assert!(
            result.is_err(),
            "attach_connect4_program should return error for invalid cgroup2 path"
        );

        let source_port = 1;
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], source_port));
        let audit = bpf.lookup_audit(&peer);
        assert!(
            audit.is_err(),
            "lookup_audit should return error for invalid source port"
        );
        // insert to map an then look up
        let key = sock_addr_audit_key::from_peer(&peer).unwrap();
        let value = sock_addr_audit_entry {
            logon_id: 999,
            process_id: 888,
            is_root: 1,
            destination_ipv4: 0x10813FA8,
            destination_port: 80,
            address_family: crate::redirector::shared_ebpf::GPA_ADDRESS_FAMILY_IPV6,
            reserved: 0,
        };
        let mut linux_value: LinuxAuditMapValue = [0; 11];
        linux_value[..7].copy_from_slice(&value.as_array());
        linux_value[7] = 8;
        linux_value[8] = 7;
        linux_value[9] = 6;
        linux_value[10] = 1;
        {
            // drop map_mut("audit_map") within this scope
            let mut audit_map: HashMap<&mut aya::maps::MapData, AuditMapKey, LinuxAuditMapValue> =
                HashMap::<&mut aya::maps::MapData, AuditMapKey, LinuxAuditMapValue>::try_from(
                    bpf.ebpf_mut().unwrap().map_mut("audit_map").unwrap(),
                )
                .unwrap();
            audit_map.insert(key.as_array(), linux_value, 0).unwrap();
        }
        let shadow = std::net::SocketAddr::from(([127, 0, 0, 2], source_port));
        assert!(bpf.lookup_audit(&shadow).is_err());
        assert!(bpf.remove_audit_map_entry(&shadow).is_err());
        let audit = bpf.lookup_audit(&peer);
        match audit {
            Ok(entry) => {
                assert_eq!(
                    entry.logon_id as u32, value.logon_id,
                    "logon_id is not equal"
                );
                assert_eq!(
                    entry.process_id, value.process_id,
                    "process_id is not equal"
                );
                assert_eq!(entry.is_admin as u32, value.is_root, "is_root is not equal");
                assert_eq!(
                    entry.destination_ipv4, value.destination_ipv4,
                    "destination_ipv4 is not equal"
                );
                assert_eq!(
                    entry.destination_port as u32, value.destination_port,
                    "destination_port is not equal"
                );
                assert_eq!(entry.address_family, crate::redirector::AddressFamily::IPv6);
                assert_eq!(entry.executable_device, 8);
                assert_eq!(entry.executable_inode, (6u64 << 32) | 7);
                assert!(entry.executable_identity_valid);
            }
            Err(err) => {
                println!("lookup_audit_internal error: {}", err);
                assert!(false, "lookup_audit_internal should not return Err");
            }
        }
        let mapped = format!("[::ffff:127.0.0.1]:{source_port}").parse().unwrap();
        assert!(bpf.lookup_audit(&mapped).is_ok());
        bpf.remove_audit_map_entry(&mapped).unwrap();
        assert!(bpf.lookup_audit(&peer).is_err());
    }
}

#[cfg(test)]
mod audit_decode_tests {
    use super::{check_policy_map_delete_result, linux_audit_entry_from_array, LinuxAuditMapValue};
    use aya::{maps::MapError, sys::SyscallError};

    #[test]
    fn policy_map_delete_accepts_success_and_repeated_absence() {
        assert!(check_policy_map_delete_result(Ok(())).unwrap());
        for _ in 0..2 {
            let missing = MapError::SyscallError(SyscallError {
                call: "bpf_map_delete_elem",
                io_error: std::io::Error::from_raw_os_error(libc::ENOENT),
            });
            assert!(!check_policy_map_delete_result(Err(missing)).unwrap());
        }
    }

    #[test]
    fn policy_map_delete_preserves_other_errors() {
        for errno in [libc::EPERM, libc::EBADF, libc::EINVAL] {
            let error = MapError::SyscallError(SyscallError {
                call: "bpf_map_delete_elem",
                io_error: std::io::Error::from_raw_os_error(errno),
            });
            let error = check_policy_map_delete_result(Err(error)).unwrap_err();
            let MapError::SyscallError(error) = error else {
                panic!("expected the original syscall error");
            };
            assert_eq!(error.call, "bpf_map_delete_elem");
            assert_eq!(error.io_error.raw_os_error(), Some(errno));
        }

        let error = MapError::SyscallError(SyscallError {
            call: "bpf_map_delete_elem",
            io_error: std::io::Error::other("Result: -2"),
        });
        let error = check_policy_map_delete_result(Err(error)).unwrap_err();
        let MapError::SyscallError(error) = error else {
            panic!("expected the original syscall error");
        };
        assert_eq!(error.io_error.raw_os_error(), None);
        assert_eq!(error.io_error.to_string(), "Result: -2");
        assert!(matches!(
            check_policy_map_delete_result(Err(MapError::KeyNotFound)),
            Err(MapError::KeyNotFound)
        ));
    }

    #[test]
    fn linux_audit_value_decodes_executable_identity() {
        let value: LinuxAuditMapValue = [
            1000,
            42,
            0,
            0x0102_0304,
            80,
            4,
            0,
            8,
            0x89AB_CDEF,
            0x0123_4567,
            1,
        ];
        let entry = linux_audit_entry_from_array(value);

        assert_eq!(entry.logon_id, 1000);
        assert_eq!(entry.process_id, 42);
        assert_eq!(entry.executable_device, 8);
        assert_eq!(entry.executable_inode, 0x0123_4567_89AB_CDEF);
        assert!(entry.executable_identity_valid);

        let mut invalid = value;
        invalid[10] = 0;
        assert!(!linux_audit_entry_from_array(invalid).executable_identity_valid);
    }

    #[test]
    fn linux_audit_value_matches_ebpf_layout() {
        assert_eq!(std::mem::size_of::<LinuxAuditMapValue>(), 44);
    }
}
