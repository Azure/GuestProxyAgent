// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT
use super::bpf_api::*;
use super::bpf_obj::*;
use super::BpfObject;
use crate::common::constants;
use crate::common::logger;
use crate::common::{
    error::{BpfErrorType, Error},
    result::Result,
};
use crate::redirector::shared_ebpf::windows_types::{
    alert_only_event, ALERT_ONLY_MAP_NAME, AUDIT_MAP_NAME, CONFIG_MAP_NAME,
    GPA_CONFIG_LOCAL_IP_BIND_MONITOR_ONLY, POLICY_MAP_NAME, SKIP_PROCESS_MAP_NAME,
};
use crate::redirector::windows::AuditKeyEntry;
use crate::redirector::{AlertOnlyEntry, AuditEntry};
use proxy_agent_shared::misc_helpers;
use std::ffi::c_void;
use std::mem::size_of_val;
use std::path::Path;

const AUTHORIZE_CONNECT4_PROGRAM: &str = "authorize_connect4";
const AUTHORIZE_CONNECT6_PROGRAM: &str = "authorize_connect6";

/// Callback function for handling alert-only events from the eBPF program.
/// # Safety
///
/// This function is unsafe because it dereferences raw pointers. The caller must ensure that
/// `context` is a valid pointer to a `tokio::sync::mpsc::UnboundedSender<AlertOnlyEntry>` and
/// `data` is a valid pointer to a buffer of size `size`.
/// Returns 0 on success, -1 on failure.
unsafe extern "C" fn alert_only_callback(
    context: *mut c_void,
    data: *mut c_void,
    size: usize,
) -> i32 {
    let sender = &*(context as *const tokio::sync::mpsc::UnboundedSender<AlertOnlyEntry>);
    let bytes = std::slice::from_raw_parts(data as *const u8, size);
    match alert_only_event::from_bytes(bytes) {
        Ok(event) => {
            let record = AlertOnlyEntry {
                audit_entry: event.to_audit_entry(),
                kernel_timestamp_ns: event.kernel_timestamp_ns,
                timestamp_utc_ns: proxy_agent_shared::misc_helpers::get_date_time_unix_nano(),
                local_ip_address: event.local_ip_address,
            };
            if sender.send(record).is_ok() {
                0
            } else {
                -1
            }
        }
        Err(_) => -1,
    }
}

// This module contains the logic to interact with the windows eBPF program & maps.
impl BpfObject {
    fn is_null(&self) -> bool {
        self.0.is_null()
    }

    pub fn new() -> Self {
        Self(
            std::ptr::null::<bpf_object>().cast_mut(),
            Vec::new(),
            super::super::EventTaskRuntime::default(),
        )
    }

    /**
    Routine Description:

        This routine load bpf object.

    Arguments:

        bpf_file_path - Path to the bpf object file.

    Return Value:

        On failure appropriate BpfErrorType is returned.
     */
    pub fn load_bpf_object(&mut self, bpf_file_path: &Path) -> Result<()> {
        if !bpf_file_path.exists() || !bpf_file_path.is_file() {
            return Err(Error::Bpf(BpfErrorType::OpenBpfObject(
                bpf_file_path.display().to_string(),
                "BPF object file does not exist or is not a file".to_string(),
            )));
        }

        logger::write_information(format!(
            "Starting redirector with ebpf file {}",
            misc_helpers::path_to_string(bpf_file_path)
        ));
        self.close_bpf_object();
        let obj = match bpf_object__open(&misc_helpers::path_to_string(bpf_file_path)) {
            Ok(obj) => obj,
            Err(e) => {
                //logger::write_error(format!("{}", e));
                // return EBPF_OPEN_ERROR;
                return Err(Error::Bpf(BpfErrorType::OpenBpfObject(
                    bpf_file_path.display().to_string(),
                    e.to_string(),
                )));
            }
        };

        if obj.is_null() {
            let error_code = libbpf_get_error()?;
            return Err(Error::Bpf(BpfErrorType::OpenBpfObject(
                bpf_file_path.display().to_string(),
                format!("bpf_object__open return null pointer with error code '{error_code}'",),
            )));
        }

        let result = match bpf_object__load(obj) {
            Ok(r) => r,
            Err(e) => {
                // logger::write_error(format!("{}", e));
                // return EBPF_LOAD_ERROR;
                return Err(Error::Bpf(BpfErrorType::LoadBpfObject(
                    bpf_file_path.display().to_string(),
                    e.to_string(),
                )));
            }
        };

        if result == 0 {
            self.0 = obj;
        } else {
            return Err(Error::Bpf(BpfErrorType::LoadBpfObject(
                bpf_file_path.display().to_string(),
                format!("bpf_object__load return with error code '{result}'"),
            )));
        }

        Ok(())
    }

    /**
    Routine Description:

        This routine attaches the IPv4 and IPv6 connect programs to bpf.

    Arguments:

    Return Value:

        On failure appropriate RESULT is returned.
     */
    pub fn attach_bpf_prog(&mut self) -> Result<()> {
        if self.is_null() {
            return Err(Error::Bpf(BpfErrorType::NullBpfObject));
        }
        self.attach_bpf_prog_by_name(AUTHORIZE_CONNECT4_PROGRAM)?;
        self.attach_bpf_prog_by_name(AUTHORIZE_CONNECT6_PROGRAM)
    }

    fn attach_bpf_prog_by_name(&mut self, program_name: &str) -> Result<()> {
        let program = match bpf_object__find_program_by_name(self.0, program_name) {
            Ok(p) => p,
            Err(e) => {
                return Err(Error::Bpf(BpfErrorType::AttachBpfProgram(
                    program_name.to_string(),
                    e.to_string(),
                )));
            }
        };
        if program.is_null() {
            if program_name == AUTHORIZE_CONNECT6_PROGRAM {
                // TODO: we need to return error once native IPv6 support is added to the BPF program
                // For now, we will just log a warning and skip attaching the program.
                logger::write_warning(format!("Program {program_name} is null, seems this program is not available in the BPF Program, skipping it."));
                return Ok(());
            }

            return Err(Error::Bpf(BpfErrorType::AttachBpfProgram(
                program_name.to_string(),
                "bpf_object__find_program_by_name return null".to_string(),
            )));
        } else {
            logger::write_information(format!("Found {program_name} program."));
        }

        let compartment_id = 1;
        let mut link: ebpf_link_t = ebpf_link_t::empty();
        let mut link: *mut ebpf_link_t = &mut link as *mut ebpf_link_t;
        match ebpf_program_attach(
            program,
            std::ptr::null(),
            &compartment_id as *const i32 as *const c_void,
            size_of_val(&compartment_id),
            &mut link as *mut *mut ebpf_link_t,
        ) {
            Ok(r) => {
                if r != 0 {
                    return Err(Error::Bpf(BpfErrorType::AttachBpfProgram(
                        program_name.to_string(),
                        format!("ebpf_program_attach return with error code '{r}'"),
                    )));
                }
                logger::write_information(format!("Successfully attached {program_name} program."));
                self.1.push(link);
            }
            Err(e) => {
                return Err(Error::Bpf(BpfErrorType::AttachBpfProgram(
                    program_name.to_string(),
                    format!("ebpf_prog_attach return with error '{e}'"),
                )));
            }
        }

        Ok(())
    }

    /**
    Routine Description:

        This routine add element to policy_map.

    Arguments:

        local_port - proxy local port.
        dest_ipv4  - destination ipv4 address.
        dest_port  - destination port.
        shared_state - shared state.

    Return Value:

        On failure appropriate RESULT is returned.
     */
    pub fn update_policy_elem_bpf_map(
        &self,
        endpoint_name: &str,
        local_port: u16,
        dest_ipv4: u32,
        dest_port: u16,
    ) -> Result<()> {
        let map_name = POLICY_MAP_NAME;
        let map_fd = self.get_bpf_map_fd(map_name)?;

        let key = destination_entry_t::from_ipv4(dest_ipv4, dest_port);
        let value = destination_entry_t::from_ipv4(
            constants::PROXY_AGENT_IP_NETWORK_BYTE_ORDER, //0x100007F - 127.0.0.1
            local_port,
        );

        let result = bpf_map_update_elem(
            map_fd,
            &key as *const destination_entry_t as *const c_void,
            &value as *const destination_entry_t as *const c_void,
            0,
        )
        .map_err(|e| {
            Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                map_name.to_string(),
                endpoint_name.to_string(),
                format!("bpf_map_update_elem returned error {e}"),
            ))
        })?;
        if result != 0 {
            return Err(Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                map_name.to_string(),
                endpoint_name.to_string(),
                format!("bpf_map_update_elem returned error code {result}"),
            )));
        }

        Ok(())
    }

    /**
    Routine Description:

        This routine close bpf object.

    Arguments:

    Return Value:

     */
    pub fn close_bpf_object(&mut self) {
        if self.0.is_null() {
            return;
        }

        for link in self.1.drain(..) {
            if link.is_null() {
                continue;
            }
            if let Err(e) = bpf_link_disconnect(link) {
                logger::write_error(format!("bpf_link_disconnect with error: {e}"));
            }
            if let Err(e) = bpf_link_destroy(link) {
                logger::write_error(format!("bpf_link_destroy with error: {e}"));
            }
        }

        if let Err(e) = bpf_object__close(self.0) {
            logger::write_error(format!("bpf_object__close with error: {e}"));
        }
        self.0 = std::ptr::null::<bpf_object>().cast_mut();
    }

    /**
    Routine Description:

        This routine lookup element from audit_map.

    Arguments:

        peer - accepted source address and port.

    Return Value:

        audit entry from audit_map on success. On failure appropriate RESULT is returned.
     */
    pub fn lookup_audit(&self, peer: &std::net::SocketAddr) -> Result<AuditEntry> {
        let map_name = AUDIT_MAP_NAME;
        let (map_fd, key_size, value_size) = self.get_bpf_map_fd_and_sizes(map_name)?;

        let key = AuditKeyEntry::from_peer(peer, key_size)?;
        let mut audit_value_entry = AuditValueEntry::empty(value_size);
        let result = bpf_map_lookup_elem(
            map_fd,
            key.value_pointer(),
            audit_value_entry.value_pointer_mut(),
        )
        .map_err(|e| {
            Error::Bpf(BpfErrorType::MapLookupElem(
                map_name.to_string(),
                peer.to_string(),
                format!("Error: {e}"),
            ))
        })?;

        if result != 0 {
            return Err(Error::Bpf(BpfErrorType::MapLookupElem(
                map_name.to_string(),
                peer.to_string(),
                format!("Result: {result}"),
            )));
        }

        audit_value_entry.to_audit_entry()
    }

    /**
    Routine Description:

        This routine add element to skip_process_map.

    Arguments:

        pid - process pid to skip redirect.

    Return Value:

        On failure appropriate RESULT is returned.
     */
    pub fn update_skip_process_map(&self, pid: u32) -> Result<()> {
        let map_name = SKIP_PROCESS_MAP_NAME;
        let map_fd = self.get_bpf_map_fd(map_name)?;

        // insert process id entry.
        let key = sock_addr_skip_process_entry { pid };
        let value = sock_addr_skip_process_entry { pid };

        let result = bpf_map_update_elem(
            map_fd,
            &key as *const sock_addr_skip_process_entry as *const c_void,
            &value as *const sock_addr_skip_process_entry as *const c_void,
            0,
        )
        .map_err(|e| {
            Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                map_name.to_string(),
                format!("insert pid: {pid}"),
                format!("bpf_map_update_elem returned error {e}"),
            ))
        })?;
        if result != 0 {
            return Err(Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                map_name.to_string(),
                format!("insert pid: {pid}"),
                format!("bpf_map_update_elem returned error code {result}"),
            )));
        }

        Ok(())
    }

    /**
    Routine Description:
        This routine delete element from policy_map.
    Arguments:
        dest_ipv4  - destination ipv4 address.
        dest_port  - destination port.
    Return Value:
        Removing a missing policy succeeds. Other failures return an appropriate RESULT.
     */
    pub fn remove_policy_elem_bpf_map(&self, dest_ipv4: u32, dest_port: u16) -> Result<()> {
        let map_name = POLICY_MAP_NAME;
        let map_fd = self.get_bpf_map_fd(map_name)?;

        let key = destination_entry_t::from_ipv4(dest_ipv4, dest_port);
        let result =
            bpf_map_delete_elem(map_fd, &key as *const destination_entry_t as *const c_void);
        Self::check_policy_map_delete_result(result, dest_ipv4, dest_port)
    }

    fn check_policy_map_delete_result(
        result: Result<i32>,
        dest_ipv4: u32,
        dest_port: u16,
    ) -> Result<()> {
        let result = result.map_err(|e| {
            Error::Bpf(BpfErrorType::MapDeleteElem(
                POLICY_MAP_NAME.to_string(),
                format!("dest_ipv4: {dest_ipv4}, dest_port: {dest_port}"),
                format!("Error: {e}"),
            ))
        })?;
        // eBPF-for-Windows returns negative errno values; an absent policy is already disabled.
        if result != 0 && result != -libc::ENOENT {
            return Err(Error::Bpf(BpfErrorType::MapDeleteElem(
                POLICY_MAP_NAME.to_string(),
                format!("dest_ipv4: {dest_ipv4}, dest_port: {dest_port}"),
                format!("Result: {result}"),
            )));
        }

        Ok(())
    }

    pub fn remove_audit_map_entry(&self, peer: &std::net::SocketAddr) -> Result<()> {
        let audit_map_name = AUDIT_MAP_NAME;
        let (map_fd, key_size, _) = self.get_bpf_map_fd_and_sizes(audit_map_name)?;

        let key = AuditKeyEntry::from_peer(peer, key_size)?;
        let result = bpf_map_delete_elem(map_fd, key.value_pointer()).map_err(|e| {
            Error::Bpf(BpfErrorType::MapDeleteElem(
                audit_map_name.to_string(),
                peer.to_string(),
                format!("Error: {e}"),
            ))
        })?;

        if result != 0 {
            return Err(Error::Bpf(BpfErrorType::MapDeleteElem(
                audit_map_name.to_string(),
                peer.to_string(),
                format!("Result: {result}"),
            )));
        }

        Ok(())
    }

    pub fn update_local_ip_bind_monitor_only(&self, enabled: bool) -> Result<()> {
        let map_name = CONFIG_MAP_NAME;
        let map_fd = self.get_bpf_map_fd(map_name)?;
        let key = GPA_CONFIG_LOCAL_IP_BIND_MONITOR_ONLY;
        let value = [u32::from(enabled)];

        let result = bpf_map_update_elem(
            map_fd,
            &key as *const u32 as *const c_void,
            value.as_ptr() as *const c_void,
            0,
        )
        .map_err(|e| {
            Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                map_name.to_string(),
                GPA_CONFIG_LOCAL_IP_BIND_MONITOR_ONLY.to_string(),
                e.to_string(),
            ))
        })?;
        if result != 0 {
            return Err(Error::Bpf(BpfErrorType::UpdateBpfMapHashMap(
                map_name.to_string(),
                GPA_CONFIG_LOCAL_IP_BIND_MONITOR_ONLY.to_string(),
                format!("bpf_map_update_elem returned error code {result}"),
            )));
        }
        Ok(())
    }

    pub fn subscribe_alert_only(
        &mut self,
        cancellation_token: tokio_util::sync::CancellationToken,
    ) -> Result<tokio::sync::mpsc::UnboundedReceiver<AlertOnlyEntry>> {
        let map_name = ALERT_ONLY_MAP_NAME;
        let map_fd = self.get_bpf_map_fd(map_name)?;
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let context = Box::into_raw(Box::new(sender));
        let ring = match ring_buffer__new(map_fd, alert_only_callback, context.cast()) {
            Ok(ring) => ring,
            Err(err) => {
                unsafe { drop(Box::from_raw(context)) };
                return Err(err);
            }
        };
        if ring.is_null() {
            unsafe { drop(Box::from_raw(context)) };
            return Err(Error::Bpf(BpfErrorType::LoadBpfMapHashMap(
                map_name.to_string(),
                "ring_buffer__new returned null".to_string(),
            )));
        }
        let ring_address = ring as usize;
        let context_address = context as usize;
        let event_reader_task = tokio::task::spawn_blocking(move || {
            let ring = ring_address as *mut ring_buffer;
            while !cancellation_token.is_cancelled() {
                match ring_buffer__poll(ring, 250) {
                    Ok(result) if result >= 0 => {}
                    Ok(result) => {
                        logger::write_warning(format!(
                            "ring_buffer__poll failed with result {result}"
                        ));
                        // TODO: Handle negative result appropriately,
                        // For now, just log and continue to poll the ring buffer
                        continue;
                    }
                    Err(err) => {
                        logger::write_warning(format!("ring_buffer__poll failed: {err}"));
                        break;
                    }
                }
            }
            let _ = ring_buffer__free(ring);
            unsafe {
                drop(Box::from_raw(
                    context_address as *mut tokio::sync::mpsc::UnboundedSender<AlertOnlyEntry>,
                ));
            }
        });
        self.2.add_task(event_reader_task);
        Ok(receiver)
    }

    fn get_bpf_map_fd(&self, map_name: &str) -> Result<i32> {
        let (map_fd, _, _) = self.get_bpf_map_fd_and_sizes(map_name)?;
        Ok(map_fd)
    }

    fn get_bpf_map_fd_and_sizes(&self, map_name: &str) -> Result<(i32, u32, u32)> {
        if self.is_null() {
            return Err(Error::Bpf(BpfErrorType::NullBpfObject));
        }

        let bpf_map = bpf_object__find_map_by_name(self.0, map_name).map_err(|e| {
            Error::Bpf(BpfErrorType::GetBpfMap(map_name.to_string(), e.to_string()))
        })?;
        if bpf_map.is_null() {
            return Err(Error::Bpf(BpfErrorType::GetBpfMap(
                map_name.to_string(),
                "bpf_object__find_map_by_name returns null pointer".to_string(),
            )));
        }

        let map_fd = bpf_map__fd(bpf_map).map_err(|e| {
            Error::Bpf(BpfErrorType::MapFileDescriptor(
                map_name.to_string(),
                e.to_string(),
            ))
        })?;
        Ok((
            map_fd,
            bpf_map_key_size(bpf_map),
            bpf_map_value_size(bpf_map),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_map_delete_accepts_success_and_repeated_absence() {
        for result in [0, -libc::ENOENT, -libc::ENOENT] {
            assert!(BpfObject::check_policy_map_delete_result(Ok(result), 123, 80).is_ok());
        }
    }

    #[test]
    fn policy_map_delete_preserves_other_native_errors() {
        for result in [-libc::EPERM, -libc::EBADF, -libc::EINVAL, libc::ENOENT] {
            let error = BpfObject::check_policy_map_delete_result(Ok(result), 123, 80).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "Failed to delete element 'dest_ipv4: 123, dest_port: 80' in BPF map 'policy_map'. Result: {result}"
                )
            );
        }
    }

    #[test]
    fn policy_map_delete_preserves_api_errors() {
        for error in [
            Error::Bpf(BpfErrorType::GetBpfApi),
            Error::Invalid("Result: -2".to_string()),
        ] {
            let detail = error.to_string();
            let error = BpfObject::check_policy_map_delete_result(Err(error), 123, 80).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "Failed to delete element 'dest_ipv4: 123, dest_port: 80' in BPF map 'policy_map'. Error: {detail}"
                )
            );
        }
    }
}
