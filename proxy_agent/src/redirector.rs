// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! This module contains the logic to redirect the http traffic to the GPA service proxy listener via eBPF.
//! The eBPF program is loaded by the GPA service and the eBPF program is used to redirect the traffic to the GPA service proxy listener.
//! GPA service update the eBPF map to allow particular http traffics to be redirected to the GPA service proxy listener.
//! When eBPF redirects the http traffic, it writes the audit information to the eBPF map.
//! The GPA service reads the audit information from the eBPF map and authorizes the requests before forwarding to the remote endpoints.
//!
//! Example
//! ```rust
//! use proxy_agent::redirector;
//! use proxy_agent::shared_state::redirector_wrapper::RedirectorSharedState;
//! use proxy_agent::shared_state::key_keeper_wrapper::KeyKeeperSharedState;
//! use proxy_agent::shared_state::agent_status_wrapper::AgentStatusSharedState;
//!
//!
//! // start the redirector with the shared state
//! let redirector_shared_state = RedirectorSharedState::new();
//! let key_keeper_shared_state = KeyKeeperSharedState::new();
//! let agent_status_shared_state = AgentStatusSharedState::new();
//! let local_port = 8080;
//! let redirector = redirector::Redirector::new(
//!    local_port,
//!    redirector_shared_state.clone(),
//!    key_keeper_shared_state.clone(),
//!    agent_status_shared_state.clone(),
//! );
//! tokio::spawn(redirector.start());
//!
//! // Update the redirect policy for the traffics
//! redirector::update_wire_server_redirect_policy(true, redirector_shared_state.clone());
//! redirector::update_imds_redirect_policy(false, redirector_shared_state.clone());
//!
//! // Get the status of the redirector
//! let status = agent_status_shared_state.get_status(AgentStatusModule::Redirector).await;
//!
//! // Close the redirector to offload the eBPF program
//! redirector::close(redirector_shared_state.clone(), agent_status_shared_state.clone()).await.unwrap();
//! ```

#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
mod linux;

mod shared_ebpf;

use crate::common::error::BpfErrorType;
use crate::common::error::Error;
use crate::common::helpers;
use crate::common::result::Result;
use crate::common::{config, logger};
use crate::provision;
use crate::shared_state::agent_status_wrapper::{AgentStatusModule, AgentStatusSharedState};
use crate::shared_state::proxy_server_wrapper::ProxyServerSharedState;
use crate::shared_state::redirector_wrapper::RedirectorSharedState;
use crate::shared_state::EventThreadsSharedState;
use crate::shared_state::SharedState;
use proxy_agent_shared::logger::LoggerLevel;
use proxy_agent_shared::misc_helpers;
use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;
use proxy_agent_shared::telemetry::event_logger;
use serde_derive::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

const ALERT_ONLY_EVENT_LOG_INTERVAL: Duration = Duration::from_secs(60 * 15); // 15 minutes

/// Runtime structure for managing event handling tasks associated with a BPF object.
#[derive(Default)]
pub(crate) struct EventTaskRuntime {
    event_cancellation_token: Option<CancellationToken>,
    /// Event handling tasks associated with this BPF object.
    /// 1. The event-processing task created during start_internal.
    /// 2. The platform ring-buffer reader task created during subscribe_alert_only.
    event_tasks: Vec<JoinHandle<()>>,
}

impl EventTaskRuntime {
    fn set_cancellation_token(&mut self, cancellation_token: CancellationToken) {
        self.event_cancellation_token = Some(cancellation_token);
    }

    fn add_task(&mut self, task: JoinHandle<()>) {
        self.event_tasks.push(task);
    }

    /// Shuts down all event handling tasks associated with this BPF object.
    /// Cancels the event cancellation token and awaits the completion of all tasks.
    /// Returns the first error encountered, if any.
    pub(crate) async fn shutdown(mut self) -> Result<()> {
        if let Some(cancellation_token) = self.event_cancellation_token.take() {
            cancellation_token.cancel();
        }

        let mut first_error = None;
        for task in self.event_tasks.drain(..) {
            if let Err(e) = task.await {
                let error = Error::Bpf(BpfErrorType::CloseBpfObject(format!(
                    "eBPF event task failed while stopping: {e}"
                )));
                logger::write_error(error.to_string());
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }

        if let Some(error) = first_error {
            return Err(error);
        }

        Ok(())
    }
}

/// Implements the `Drop` trait for `EventTaskRuntime`.
/// Ensures that all event handling tasks are aborted and the cancellation token is triggered when the runtime is dropped.
impl Drop for EventTaskRuntime {
    fn drop(&mut self) {
        if let Some(cancellation_token) = self.event_cancellation_token.take() {
            cancellation_token.cancel();
        }
        for task in self.event_tasks.drain(..) {
            task.abort();
        }
    }
}

#[cfg(not(windows))]
pub use linux::BpfObject;
#[cfg(windows)]
pub use windows::BpfObject;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[repr(u32)]
pub enum AddressFamily {
    #[default]
    IPv4 = 4,
    IPv6 = 6,
}

impl AddressFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IPv4 => "IPv4",
            Self::IPv6 => "IPv6",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[repr(C)]
pub struct AuditEntry {
    pub logon_id: u64,
    pub process_id: u32,
    pub is_admin: i32,
    pub destination_ipv4: u32, // in network byte order
    pub destination_port: u16, // in network byte order
    #[serde(default)]
    pub address_family: AddressFamily,
    #[serde(default)]
    pub executable_device: u64,
    #[serde(default)]
    pub executable_inode: u64,
    #[serde(default)]
    pub executable_identity_valid: bool,
}

impl AuditEntry {
    pub fn empty() -> Self {
        AuditEntry {
            logon_id: 0,
            process_id: 0,
            is_admin: 0,
            destination_ipv4: 0,
            destination_port: 0,
            address_family: AddressFamily::IPv4,
            executable_device: 0,
            executable_inode: 0,
            executable_identity_valid: false,
        }
    }

    pub fn destination_port_in_host_byte_order(&self) -> u16 {
        u16::from_be(self.destination_port)
    }

    pub fn destination_ipv4_addr(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.destination_ipv4.to_be())
    }
}

pub struct AlertOnlyEntry {
    pub kernel_timestamp_ns: u64,
    pub local_ip_address: [u32; 4],
    pub audit_entry: AuditEntry,
    pub timestamp_utc_ns: i128, // in nanoseconds since Unix epoch
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct AlertOnlyEventKey {
    logon_id: u64,
    process_id: u32,
    destination_ipv4: u32,
    destination_port: u16,
    address_family: u32,
}

impl From<&AuditEntry> for AlertOnlyEventKey {
    fn from(entry: &AuditEntry) -> Self {
        Self {
            logon_id: entry.logon_id,
            process_id: entry.process_id,
            destination_ipv4: entry.destination_ipv4,
            destination_port: entry.destination_port,
            address_family: entry.address_family as u32,
        }
    }
}

struct AlertOnlyEventRateLimiter {
    last_event_log_times: HashMap<AlertOnlyEventKey, Instant>,
}

impl AlertOnlyEventRateLimiter {
    fn new() -> Self {
        Self {
            last_event_log_times: HashMap::new(),
        }
    }

    fn should_log(&mut self, key: AlertOnlyEventKey, now: Instant) -> bool {
        // clean up old entries that have exceeded the log interval
        self.last_event_log_times.retain(|_, last_log_time| {
            now.saturating_duration_since(*last_log_time) < ALERT_ONLY_EVENT_LOG_INTERVAL
        });

        if self
            .last_event_log_times
            .get(&key)
            .is_some_and(|last_log_time| {
                now.saturating_duration_since(*last_log_time) < ALERT_ONLY_EVENT_LOG_INTERVAL
            })
        {
            return false;
        }

        self.last_event_log_times.insert(key, now);
        true
    }
}

pub struct Redirector {
    local_port: u16,
    shared_state: SharedState,
    cancellation_token: CancellationToken,
}

impl Redirector {
    pub fn new(
        local_port: u16,
        shared_state: &SharedState,
        cancellation_token: CancellationToken,
    ) -> Self {
        Redirector {
            local_port,
            shared_state: shared_state.clone(),
            cancellation_token,
        }
    }

    const MAX_RETRIES: usize = 5;
    const RETRY_INTERVAL_MS: u64 = 10;

    /// Reports cancellation-cleanup errors; startup health is published through module status.
    pub async fn start(&self) -> Result<()> {
        if self.cancellation_token.is_cancelled() {
            return Ok(());
        }

        let message = "eBPF redirector is starting";
        if let Err(e) = self
            .shared_state
            .get_agent_status_shared_state()
            .set_module_status_message(message.to_string(), AgentStatusModule::Redirector)
            .await
        {
            logger::write_error(format!(
                "Failed to set error status '{message}' for redirector: {e}"
            ));
        }

        self.finish_start(self.start_impl().await).await
    }

    async fn finish_start(&self, startup_result: Result<()>) -> Result<()> {
        let mut cleanup_result = Ok(());
        let level = match startup_result {
            Ok(_) if !self.cancellation_token.is_cancelled() => LoggerLevel::Info,
            Ok(_) => {
                cleanup_result = close(
                    self.shared_state.get_redirector_shared_state(),
                    self.shared_state.get_agent_status_shared_state(),
                )
                .await;
                if let Err(e) = &cleanup_result {
                    logger::write_error(format!(
                        "Failed to close redirector after startup cancellation: {e}"
                    ));
                    LoggerLevel::Error
                } else {
                    LoggerLevel::Info
                }
            }
            Err(_) => {
                let _ = self
                    .shared_state
                    .get_agent_status_shared_state()
                    .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
                    .await;
                LoggerLevel::Error
            }
        };
        event_logger::write_event(
            level,
            self.get_status_message().await,
            "start",
            "redirector",
            logger::AGENT_LOGGER_KEY,
        );
        cleanup_result
    }

    async fn start_impl(&self) -> Result<()> {
        for _ in 0..Self::MAX_RETRIES {
            if self.cancellation_token.is_cancelled() {
                return Err(Error::Bpf(BpfErrorType::FailedToStartRedirector));
            }
            match self.start_internal().await {
                Ok(_) => return Ok(()),
                Err(e) => {
                    self.set_error_status(format!("Failed to start redirector: {e}"))
                        .await;
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(Self::RETRY_INTERVAL_MS)).await;
        }

        Err(Error::Bpf(BpfErrorType::FailedToStartRedirector))
    }

    async fn start_internal(&self) -> Result<()> {
        #[cfg(windows)]
        {
            self.initialized()?;
        }

        let mut bpf_object = self.load_bpf_object()?;

        logger::write_information("Success loaded bpf object.".to_string());

        // maps
        let pid = std::process::id();
        bpf_object.update_skip_process_map(pid)?;
        logger::write_information(format!(
            "Success updated bpf skip_process map with pid={pid}."
        ));

        // Do not update redirect policy map here, it will be updated by provision module
        // When provision is finished, it will call update_xxx_redirect_policy functions to update the redirect policy maps.

        // programs
        self.attach_bpf_prog(&mut bpf_object)?;
        logger::write_information("Success attached bpf prog.".to_string());

        let event_cancellation_token = self.cancellation_token.child_token();
        bpf_object
            .event_runtime_mut()
            .set_cancellation_token(event_cancellation_token.clone());
        match bpf_object.subscribe_alert_only(event_cancellation_token.clone()) {
            Ok(receiver) => {
                // Handle the received alert-only events here, spawn a task to process them
                let event_processor_task = tokio::spawn(process_alert_only_events(
                    receiver,
                    self.shared_state.get_proxy_server_shared_state(),
                    event_cancellation_token,
                ));
                bpf_object
                    .event_runtime_mut()
                    .add_task(event_processor_task);
            }
            Err(e) => {
                logger::write_error(format!("Failed to subscribe to alert-only events: {e}"));
            }
        }

        if let Err(e) = self
            .shared_state
            .get_redirector_shared_state()
            .update_bpf_object(Arc::new(Mutex::new(bpf_object)))
            .await
        {
            logger::write_error(format!("Failed to update bpf object in shared state: {e}"));
        }
        if let Err(e) = self
            .shared_state
            .get_redirector_shared_state()
            .set_local_port(self.local_port)
            .await
        {
            logger::write_error(format!("Failed to set local port in shared state: {e}"));
        }
        let message = helpers::write_startup_event(
            "Started Redirector with eBPF maps",
            "start",
            "redirector",
            logger::AGENT_LOGGER_KEY,
        );
        if let Err(e) = self
            .shared_state
            .get_agent_status_shared_state()
            .set_module_status_message(message.to_string(), AgentStatusModule::Redirector)
            .await
        {
            logger::write_error(format!(
                "Failed to set module status message in shared state: {e}"
            ));
        }
        if let Err(e) = self
            .shared_state
            .get_agent_status_shared_state()
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::Redirector)
            .await
        {
            logger::write_error(format!("Failed to set module state in shared state: {e}"));
        }

        // report redirector ready for provision
        provision::redirector_ready(EventThreadsSharedState::new(&self.shared_state)).await;

        Ok(())
    }

    async fn get_status_message(&self) -> String {
        self.shared_state
            .get_agent_status_shared_state()
            .get_module_status(AgentStatusModule::Redirector)
            .await
            .message
    }

    async fn set_error_status(&self, message: String) {
        if let Err(e) = self
            .shared_state
            .get_agent_status_shared_state()
            .set_module_status_message(message.to_string(), AgentStatusModule::Redirector)
            .await
        {
            logger::write_error(format!(
                "Failed to set error status '{message}' for redirector: {e}"
            ));
        }
    }
}

#[cfg(windows)]
pub fn get_audit_from_stream_socket(raw_socket_id: usize) -> Result<AuditEntry> {
    windows::get_audit_from_redirect_context(raw_socket_id)
}

async fn process_alert_only_events(
    mut receiver: tokio::sync::mpsc::UnboundedReceiver<AlertOnlyEntry>,
    proxy_server_shared_state: ProxyServerSharedState,
    cancellation_token: CancellationToken,
) {
    let mut rate_limiter = AlertOnlyEventRateLimiter::new();
    loop {
        tokio::select! {
            _ = cancellation_token.cancelled() => return,
            record = receiver.recv() => {
                let Some(record) = record else { return; };
                if !rate_limiter.should_log((&record.audit_entry).into(), Instant::now()) {
                    continue;
                }

                let entry = record.audit_entry;
                let destination_ip = entry.destination_ipv4_addr();
                let destination_port = entry.destination_port_in_host_byte_order();
                //TODO: handle IPv6 addresses as well
                let local_ip = Ipv4Addr::from_bits(record.local_ip_address[0].to_be());
                let claims = crate::proxy::Claims::from_audit_entry(
                    &entry,
                    local_ip.into(),
                    0, // not used for alert-only, so just use 0
                    None, // No logger for alert-only events, use the system logger instead
                    proxy_server_shared_state.clone(),
                )
                .await;
                let message = format!(
                    "eBPF alert-only connection: timestampUtcNs={}, kernelTimestampNs={}, localIp={}, userName={}, userId={}, processId={}, processName={}, processFullPath={}, processCmdLine={}, runAsElevated={}, destination={}:{}",
                    record.timestamp_utc_ns,
                    record.kernel_timestamp_ns,
                    local_ip,
                    claims.userName,
                    claims.userId,
                    claims.processId,
                    claims.processName.to_string_lossy(),
                    claims.processFullPath.display(),
                    claims.processCmdLine,
                    claims.runAsElevated,
                    destination_ip,
                    destination_port,
                );

                event_logger::write_event(
                    LoggerLevel::Warn,
                    message,
                    "process_alert_only_events",
                    "redirector",
                    logger::AGENT_LOGGER_KEY,
                );
            }
        }
    }
}

pub fn ip_to_string(ip: u32) -> String {
    let mut ip_str = String::new();

    let seg_number = 16 * 16;
    let seg = ip % seg_number;
    ip_str.push_str(seg.to_string().as_str());
    ip_str.push('.');

    let ip = ip / seg_number;
    let seg = ip % seg_number;
    ip_str.push_str(seg.to_string().as_str());
    ip_str.push('.');

    let ip = ip / seg_number;
    let seg = ip % seg_number;
    ip_str.push_str(seg.to_string().as_str());
    ip_str.push('.');

    let ip = ip / seg_number;
    let seg = ip % seg_number;
    ip_str.push_str(seg.to_string().as_str());

    ip_str
}

pub fn string_to_ip(ip_str: &str) -> u32 {
    let ip_str_seg: Vec<&str> = ip_str.split('.').collect();
    if ip_str_seg.len() != 4 {
        logger::write_warning(format!("string_to_ip:: ip_str {ip_str} is invalid"));
        return 0;
    }

    let mut ip: u32 = 0;
    let mut seg: u32 = 1;
    let seg_number = 16 * 16;
    for str in ip_str_seg {
        match str.parse::<u8>() {
            Ok(n) => {
                ip += (n as u32) * seg;
            }
            Err(e) => {
                logger::write_warning(format!(
                    "string_to_ip:: error parsing ip segment {ip_str} with error: {e}"
                ));
                return 0;
            }
        }
        if seg < 16777216 {
            seg *= seg_number;
        }
    }

    ip
}

pub fn get_ebpf_file_path() -> PathBuf {
    // get ebpf file full path from environment variable
    let mut bpf_file_path = config::get_ebpf_file_full_path().unwrap_or_default();
    let ebpf_file_name = config::get_ebpf_program_name();
    #[cfg(not(windows))]
    {
        if !bpf_file_path.exists() {
            // linux ebpf file default to /usr/lib/azure-proxy-agent folder
            bpf_file_path = PathBuf::from(format!("/usr/lib/azure-proxy-agent/{ebpf_file_name}"));
        }
    }
    if !bpf_file_path.exists() {
        // default to current exe folder
        bpf_file_path = misc_helpers::get_current_exe_dir();
        bpf_file_path.push(ebpf_file_name);
    }
    bpf_file_path
}

pub async fn lookup_audit(
    peer: &std::net::SocketAddr,
    redirector_shared_state: &RedirectorSharedState,
) -> Result<AuditEntry> {
    if let Ok(Some(bpf_object)) = redirector_shared_state.get_bpf_object().await {
        bpf_object.lock().unwrap().lookup_audit(peer)
    } else {
        Err(Error::Bpf(BpfErrorType::NullBpfObject))
    }
}

pub async fn remove_audit(
    peer: &std::net::SocketAddr,
    redirector_shared_state: &RedirectorSharedState,
) -> Result<()> {
    if let Ok(Some(bpf_object)) = redirector_shared_state.get_bpf_object().await {
        bpf_object.lock().unwrap().remove_audit_map_entry(peer)
    } else {
        Err(Error::Bpf(BpfErrorType::NullBpfObject))
    }
}

/// Update the local IP bind monitor only setting in the eBPF configuration map.
pub async fn update_local_ip_bind_monitor_only(
    enabled: bool,
    redirector_shared_state: RedirectorSharedState,
) -> Result<()> {
    if let Ok(Some(bpf_object)) = redirector_shared_state.get_bpf_object().await {
        bpf_object
            .lock()
            .unwrap()
            .update_local_ip_bind_monitor_only(enabled)
    } else {
        Err(Error::Bpf(BpfErrorType::NullBpfObject))
    }
}

pub async fn close(
    redirector_shared_state: RedirectorSharedState,
    agent_status_shared_state: AgentStatusSharedState,
) -> Result<()> {
    #[cfg(windows)]
    {
        windows::close_bpf_object(redirector_shared_state).await?;
    }

    #[cfg(not(windows))]
    {
        linux::close_bpf_object(redirector_shared_state).await?;
    }

    agent_status_shared_state
        .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
        .await?;
    Ok(())
}

#[cfg(not(windows))]
pub use linux::update_imds_redirect_policy;
#[cfg(windows)]
pub use windows::update_imds_redirect_policy;

#[cfg(not(windows))]
pub use linux::update_wire_server_redirect_policy;
#[cfg(windows)]
pub use windows::update_wire_server_redirect_policy;

#[cfg(not(windows))]
pub use linux::update_hostga_redirect_policy;
#[cfg(windows)]
pub use windows::update_hostga_redirect_policy;

#[cfg(test)]
mod tests {
    use super::{AlertOnlyEventKey, AlertOnlyEventRateLimiter, ALERT_ONLY_EVENT_LOG_INTERVAL};
    use std::time::{Duration, Instant};

    #[tokio::test]
    async fn cancelled_start_completion_returns_cleanup_error_before_empty_slot_close() {
        let shared_state = crate::shared_state::SharedState::start_all();
        let redirector_state = shared_state.get_redirector_shared_state();
        let agent_status = shared_state.get_agent_status_shared_state();
        let bpf_object = std::sync::Arc::new(std::sync::Mutex::new(super::BpfObject::default()));
        let poisoning_object = bpf_object.clone();
        assert!(std::thread::spawn(move || {
            let _guard = poisoning_object.lock().unwrap();
            panic!("Injected BPF object lock poisoning for startup cleanup.");
        })
        .join()
        .is_err());
        redirector_state
            .update_bpf_object(bpf_object)
            .await
            .unwrap();
        let cancellation = shared_state.get_cancellation_token().child_token();
        let redirector = super::Redirector::new(3080, &shared_state, cancellation.clone());
        cancellation.cancel();

        let result = redirector.finish_start(Ok(())).await;
        let slot_empty = redirector_state
            .get_bpf_object()
            .await
            .map(|object| object.is_none());
        let second_close = super::close(redirector_state, agent_status).await;
        shared_state.get_cancellation_token().cancel();

        match result {
            Err(crate::common::error::Error::Bpf(
                crate::common::error::BpfErrorType::CloseBpfObject(message),
            )) => assert!(message.contains("BPF object lock is poisoned")),
            other => panic!("Expected startup cleanup failure, got {other:?}"),
        }
        assert!(slot_empty.unwrap());
        assert!(second_close.is_ok());
    }

    #[tokio::test]
    async fn start_completion_preserves_status_driven_startup_failure_and_clean_cancellation() {
        use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;

        for startup_failed in [false, true] {
            let shared_state = crate::shared_state::SharedState::start_all();
            let agent_status = shared_state.get_agent_status_shared_state();
            agent_status
                .set_module_status_message(
                    "Original startup message".to_string(),
                    crate::shared_state::agent_status_wrapper::AgentStatusModule::Redirector,
                )
                .await
                .unwrap();
            let cancellation = shared_state.get_cancellation_token().child_token();
            let redirector = super::Redirector::new(3080, &shared_state, cancellation.clone());
            cancellation.cancel();
            let startup_result = if startup_failed {
                Err(crate::common::error::Error::Bpf(
                    crate::common::error::BpfErrorType::FailedToStartRedirector,
                ))
            } else {
                Ok(())
            };

            let result = redirector.finish_start(startup_result).await;
            let status = agent_status
                .get_module_status(
                    crate::shared_state::agent_status_wrapper::AgentStatusModule::Redirector,
                )
                .await;
            shared_state.get_cancellation_token().cancel();

            assert!(result.is_ok());
            assert_eq!(ModuleState::STOPPED, status.status);
            assert_eq!("Original startup message", status.message);
        }
    }

    #[test]
    fn alert_only_event_logging_is_rate_limited_per_identity() {
        let start = Instant::now();
        let mut rate_limiter = AlertOnlyEventRateLimiter::new();
        let key = AlertOnlyEventKey {
            logon_id: 1,
            process_id: 2,
            destination_ipv4: 3,
            destination_port: 4,
            address_family: 4,
        };

        assert!(rate_limiter.should_log(key, start));
        assert!(!rate_limiter.should_log(
            key,
            start + ALERT_ONLY_EVENT_LOG_INTERVAL - Duration::from_nanos(1)
        ));

        let different_process = AlertOnlyEventKey {
            process_id: 5,
            ..key
        };
        let different_user = AlertOnlyEventKey { logon_id: 6, ..key };
        let different_destination_ip = AlertOnlyEventKey {
            destination_ipv4: 7,
            ..key
        };
        let different_destination_port = AlertOnlyEventKey {
            destination_port: 8,
            ..key
        };
        assert!(rate_limiter.should_log(different_process, start));
        assert!(rate_limiter.should_log(different_user, start));
        assert!(rate_limiter.should_log(different_destination_ip, start));
        assert!(rate_limiter.should_log(different_destination_port, start));
        assert!(rate_limiter.should_log(key, start + ALERT_ONLY_EVENT_LOG_INTERVAL));
    }

    #[tokio::test]
    async fn ip_to_string_test() {
        let ip = 0x10813FA8u32;
        let ip_str = super::ip_to_string(ip);
        assert_eq!("168.63.129.16", ip_str, "ip_str mismatch.");
        let new_ip = super::string_to_ip(&ip_str);
        assert_eq!(ip, new_ip, "ip mismatch.");

        let ip = 0x100007Fu32;
        let ip_str = super::ip_to_string(ip);
        assert_eq!("127.0.0.1", ip_str, "ip_str mismatch.");

        let new_ip = super::string_to_ip("1270.0.0.1");
        assert_eq!(0, new_ip, "ip must be 0 since the 1270.0.0.1 is invalid.");
        let new_ip = super::string_to_ip("1270.0.1");
        assert_eq!(0, new_ip, "ip must be 0 since the 1270.0.1 is invalid.");
    }
}
