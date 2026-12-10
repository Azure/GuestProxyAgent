// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! The key keeper module is responsible for polling the secure channel status from the WireServer endpoint.
//! It polls the secure channel status at a specified interval and update the secure channel state, key details, access control rule details.
//! This module will be launched when the GPA service is started.
//! It start the redirector/eBPF module when the key keeper task is running.
//! Example:
//! ```rust
//! use proxy_agent::key_keeper;
//! use proxy_agent::shared_state::SharedState;
//! use std::sync::{Arc, Mutex};
//! use hyper::Uri;
//! use std::path::PathBuf;
//! use std::time::Duration;
//!
//! let shared_state = SharedState::start_all();
//! let host = "127.0.0.1".to_string();
//! let port = 8081u16;
//! let key_dir = PathBuf::from("path");
//! let interval = Duration::from_secs(10);
//! let config_start_redirector = false;
//! let key_keeper = key_keeper::KeyKeeper::new(host, port, key_dir, interval, config_start_redirector, &shared_state);
//! tokio::spawn(key_keeper.poll_secure_channel_status());
//! ```

pub mod key;
pub mod local_rules;

use self::key::Key;
use self::local_rules::{
    get_rules_dir_from_key_dir, resolve_effective_rules, LocalRuleStateTracker, LocalRuleTarget,
};
use crate::common::error::{Error, KeyErrorType};
use crate::common::result::Result;
use crate::common::{constants, helpers, logger};
use crate::key_keeper::key::{AuthorizationItem, AuthorizationRules, KeyStatus};
use crate::provision;
use crate::proxy::authorization_rules::{AuthorizationRulesForLogging, ComputedAuthorizationRules};
use crate::shared_state::access_control_wrapper::AccessControlSharedState;
use crate::shared_state::agent_status_wrapper::{AgentStatusModule, AgentStatusSharedState};
use crate::shared_state::connection_summary_wrapper::ConnectionSummarySharedState;
use crate::shared_state::key_keeper_wrapper::KeyKeeperSharedState;
use crate::shared_state::provision_wrapper::ProvisionSharedState;
use crate::shared_state::redirector_wrapper::RedirectorSharedState;
use crate::shared_state::{EventThreadsSharedState, SharedState};
use crate::{acl, redirector};
use proxy_agent_shared::common_state::CommonState;
use proxy_agent_shared::logger::LoggerLevel;
use proxy_agent_shared::misc_helpers;
use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;
use proxy_agent_shared::telemetry::event_logger;
use std::fs;
use std::path::Path;
use std::time::Instant;
use std::{path::PathBuf, time::Duration};
use tokio_util::sync::CancellationToken;

//pub const RUNNING_STATE: &str = "running";
pub const DISABLE_STATE: &str = "disabled";
pub const MUST_SIG_WIRESERVER: &str = "wireserver";
pub const MUST_SIG_WIRESERVER_IMDS: &str = "wireserverandimds";
pub const UNKNOWN_STATE: &str = "Unknown";
static FREQUENT_PULL_INTERVAL: Duration = Duration::from_secs(1); // 1 second
const FREQUENT_PULL_TIMEOUT_IN_MILLISECONDS: u128 = 300000; // 5 minutes
const PROVISION_TIMEOUT_IN_MILLISECONDS: u128 = 120000; // 2 minute
const DELAY_START_EVENT_THREADS_IN_MILLISECONDS: u128 = 60000; // 1 minute

#[derive(Clone)]
pub struct KeyKeeper {
    /// host: the WireServer host to poll the secure channel status
    host: String,
    /// port: the WireServer port to poll the secure channel status
    port: u16,
    /// key_dir: the folder to save the key details
    key_dir: PathBuf,
    /// rules_dir: the folder to save customer-managed local access control rules
    rules_dir: PathBuf,
    /// status_dir: the folder to log the access control rule details
    status_dir: PathBuf,
    /// interval: the interval to poll the secure channel status
    interval: Duration,
    /// cancellation_token: the cancellation token to cancel the key keeper task
    cancellation_token: CancellationToken,
    /// key_keeper_shared_state: the sender for the key details, secure channel state, access control rule
    key_keeper_shared_state: KeyKeeperSharedState,
    /// common_state: the sender for the common states
    common_state: CommonState,
    /// redirector_shared_state: the sender for the redirector/eBPF module
    redirector_shared_state: RedirectorSharedState,
    /// provision_shared_state: the sender for the provision state
    provision_shared_state: ProvisionSharedState,
    /// agent_status_shared_state: the sender for the agent status
    agent_status_shared_state: AgentStatusSharedState,
    /// access_control_shared_state: the sender for the access control rules
    access_control_shared_state: AccessControlSharedState,
    /// connection_summary_shared_state: the sender for the connection summary module
    connection_summary_shared_state: ConnectionSummarySharedState,
}

/// Reason for waking up from sleep
/// Used in the pull_secure_channel_status loop
/// Notified: woke up due to notification
/// TimerElapsed: woke up due to sleep-timer elapsed
enum WakeReason {
    Notified,
    TimerElapsed,
}

/// Determines whether soft audit should be enabled based on the WireServer and IMDS rules and their descriptors.
/// return true when any of the host service is in Audit mode and its “enableSoftAudit” is set to true
/// return false  otherwise
fn should_enable_soft_audit(
    wireserver_rules: &Option<AuthorizationItem>,
    wireserver_rule_id_descriptor: &key::RuleIdDescriptor,
    imds_rules: &Option<AuthorizationItem>,
    imds_rule_id_descriptor: &key::RuleIdDescriptor,
) -> bool {
    (wireserver_rule_id_descriptor.enable_soft_audit
        && wireserver_rules
            .as_ref()
            .is_some_and(|rules| rules.mode.eq_ignore_ascii_case("audit")))
        || (imds_rule_id_descriptor.enable_soft_audit
            && imds_rules
                .as_ref()
                .is_some_and(|rules| rules.mode.eq_ignore_ascii_case("audit")))
}

impl KeyKeeper {
    pub fn new(
        host: String,
        port: u16,
        key_dir: PathBuf,
        status_dir: PathBuf,
        interval: Duration,
        shared_state: &SharedState,
    ) -> Self {
        let rules_dir = get_rules_dir_from_key_dir(&key_dir);
        KeyKeeper {
            host,
            port,
            key_dir,
            rules_dir,
            status_dir,
            interval,
            cancellation_token: shared_state.get_cancellation_token(),
            key_keeper_shared_state: shared_state.get_key_keeper_shared_state(),
            common_state: shared_state.get_common_state(),
            redirector_shared_state: shared_state.get_redirector_shared_state(),
            provision_shared_state: shared_state.get_provision_shared_state(),
            agent_status_shared_state: shared_state.get_agent_status_shared_state(),
            access_control_shared_state: shared_state.get_access_control_shared_state(),
            connection_summary_shared_state: shared_state.get_connection_summary_shared_state(),
        }
    }

    /// poll secure channel status at interval from the WireServer endpoint
    pub async fn poll_secure_channel_status(&self) {
        self.update_status_message("poll secure channel status task started.".to_string(), true)
            .await;

        // Ensure the key and rules directories exist and are secure
        self.ensure_secure_directory(&self.key_dir, "key");
        self.ensure_secure_directory(&self.rules_dir, "rules");

        // status dir, no need to be secure, just create if not exists
        self.create_folder_if_not_exists(&self.status_dir, "status");

        // acl current executable dir
        #[cfg(windows)]
        {
            if let Ok(current_exe) = std::env::current_exe() {
                if let Some(current_dir) = current_exe.parent() {
                    if let Err(e) = acl::acl_directory(current_dir.to_path_buf()) {
                        logger::write_warning(format!(
                            "Current executable directory {} ACLed failed with error {}.",
                            misc_helpers::path_to_string(current_dir),
                            e
                        ));
                    }
                }
            }
        }

        tokio::select! {
            _ = self.loop_poll() => {
                self.update_status_message("poll_secure_channel_status task exited.".to_string(), true).await;

            },
            _ = self.cancellation_token.cancelled() => {
                self.update_status_message("poll_secure_channel_status task cancelled.".to_string(), true).await;
                self.stop().await;
            }
        }
    }

    /// Loop to poll the secure channel status from the WireServer endpoint
    async fn loop_poll(&self) {
        let mut first_iteration: bool = true;
        let mut started_event_threads: bool = false;
        let mut provision_timeout: bool = false;
        let mut local_rule_state_tracker = LocalRuleStateTracker::default();
        let notify = match self.key_keeper_shared_state.get_notify().await {
            Ok(notify) => notify,
            Err(e) => {
                logger::write_error(format!("Failed to get notify: {e}"));
                return;
            }
        };

        // set the key keeper task state to running
        if let Err(e) = self
            .agent_status_shared_state
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::KeyKeeper)
            .await
        {
            logger::write_error(format!(
                "Failed to set key_keeper module state to 'Running' with error: {e} "
            ));
        }

        let mut provision_start_time = Instant::now();
        let mut redirect_policy_updated = false;
        let mut previous_key_status_message: Option<String> = None;
        loop {
            if !first_iteration {
                let current_state = match self
                    .key_keeper_shared_state
                    .get_current_secure_channel_state()
                    .await
                {
                    Ok(state) => state,
                    Err(e) => {
                        logger::write_warning(format!(
                            "Failed to get current secure channel state: {e}"
                        ));
                        UNKNOWN_STATE.to_string()
                    }
                };

                let sleep_interval = self.calculate_sleep_duration(&current_state);
                let (continue_loop, reset_timer) = self
                    .handle_notification(&notify, sleep_interval, &current_state)
                    .await;

                if reset_timer {
                    provision_start_time = Instant::now();
                    provision_timeout = false;
                }

                if !continue_loop {
                    continue;
                }
            }
            first_iteration = false;

            self.handle_provision_timeout(&mut provision_start_time, &mut provision_timeout)
                .await;
            started_event_threads = self.handle_event_threads_start(started_event_threads).await;

            let status = match key::get_status(&self.host, self.port).await {
                Ok(s) => s,
                Err(e) => {
                    self.update_status_message(format!("Failed to get key status - {e}"), true)
                        .await;
                    // failed to get status, skip to next iteration
                    continue;
                }
            };
            let key_status_message = format!("Got key status successfully: {status}.");
            if !Self::should_emit_key_status_event(
                previous_key_status_message.as_ref(),
                &key_status_message,
            ) {
                // Keep unchanged key status as verbose log only to avoid event spam.
                logger::write(key_status_message);
            } else {
                // Emit event only when the key status payload changes.
                event_logger::write_event(
                    LoggerLevel::Warn,
                    key_status_message.clone(),
                    "poll_secure_channel_status",
                    "key_keeper",
                    logger::AGENT_LOGGER_KEY,
                );
                previous_key_status_message = Some(key_status_message);
            }

            self.update_access_control_rules(&status, &mut local_rule_state_tracker)
                .await;

            let state = status.get_secure_channel_state();
            let secure_channel_state_updated = self
                .key_keeper_shared_state
                .update_current_secure_channel_state(state.to_string())
                .await;

            if !self.handle_key_acquisition(&status, &state).await {
                // Handle key acquisition failed, skip to next iteration
                continue;
            }

            if self
                .handle_secure_channel_state_change(
                    secure_channel_state_updated,
                    &state,
                    &status,
                    &mut redirect_policy_updated,
                )
                .await
            {
                // successfully handled secure channel state change, skip to next iteration
                continue;
            }

            // check and update the redirect policy if not updated successfully before, try again here
            // this could happen when the eBPF/redirector or proxy_server module was not started yet before
            if !redirect_policy_updated {
                logger::write_warning(
                    "redirect policy was not update successfully before, retrying now".to_string(),
                );
                redirect_policy_updated = self.update_redirector_policy(&status).await;
            }
        }
    }

    /// Calculate sleep duration based on current secure channel state
    fn calculate_sleep_duration(&self, current_state: &str) -> Duration {
        if current_state == UNKNOWN_STATE
            && helpers::get_elapsed_time_in_millisec() < FREQUENT_PULL_TIMEOUT_IN_MILLISECONDS
        {
            // frequent poll the secure channel status every second for the first 5 minutes
            // until the secure channel state is known
            FREQUENT_PULL_INTERVAL
        } else {
            self.interval
        }
    }

    async fn wait_for_wake(notify: &tokio::sync::Notify, sleep_interval: Duration) -> WakeReason {
        tokio::select! {
        // if a notification arrives
        _ = notify.notified() => WakeReason::Notified,
        // if the sleep duration elapses
        _ = tokio::time::sleep(sleep_interval) => WakeReason::TimerElapsed,
        }
    }

    /// Handle notification and sleep logic
    /// Returns (continue_loop, reset_timer)
    async fn handle_notification(
        &self,
        notify: &tokio::sync::Notify,
        sleep_interval: Duration,
        current_state: &str,
    ) -> (bool, bool) {
        let start_time = Instant::now();

        match Self::wait_for_wake(notify, sleep_interval).await {
            WakeReason::Notified => {
                self.handle_notified_state(current_state, sleep_interval, start_time)
                    .await
            }
            WakeReason::TimerElapsed => (true, false),
        }
    }

    /// Handle the notified state - either reset or continue with key latched
    /// Returns (continue_loop, reset_timer)
    async fn handle_notified_state(
        &self,
        current_state: &str,
        sleep_interval: Duration,
        current_loop_iteration_start_time: Instant,
    ) -> (bool, bool) {
        // notify to query the secure channel status immediately when the secure channel state is unknown or disabled
        // this is to handle quicker response to the secure channel state change during VM provisioning.
        if self.should_reset_state(current_state) {
            self.reset_state_on_notification(current_state).await
        } else {
            self.continue_with_key_latched(
                current_state,
                sleep_interval,
                current_loop_iteration_start_time,
            )
            .await
        }
    }

    /// Check if the state should be reset based on current secure channel state
    fn should_reset_state(&self, current_state: &str) -> bool {
        current_state == DISABLE_STATE || current_state == UNKNOWN_STATE
    }

    /// Reset state when notified in disabled or unknown state
    /// Returns (continue_loop, reset_timer)
    async fn reset_state_on_notification(&self, current_state: &str) -> (bool, bool) {
        logger::write_warning(format!(
            "poll_secure_channel_status task notified and secure channel state is '{current_state}', reset states and start poll status now."
        ));

        provision::key_latch_ready_state_reset(self.provision_shared_state.clone()).await;

        if let Err(e) = self
            .key_keeper_shared_state
            .update_current_secure_channel_state(UNKNOWN_STATE.to_string())
            .await
        {
            logger::write_warning(format!(
                "Failed to update secure channel state to 'Unknown': {e}"
            ));
        }

        (true, true)
    }

    /// Continue with key latched when notified in a stable state
    /// Returns (continue_loop, reset_timer)
    async fn continue_with_key_latched(
        &self,
        current_state: &str,
        sleep_interval: Duration,
        current_loop_iteration_start_time: Instant,
    ) -> (bool, bool) {
        // report key latched ready to try update the provision finished time_tick
        provision::key_latched(self.create_event_threads_shared_state()).await;

        self.handle_remaining_sleep(
            current_state,
            sleep_interval,
            current_loop_iteration_start_time,
        )
        .await;

        (true, false)
    }

    /// Handle the remaining sleep time after the notification
    async fn handle_remaining_sleep(
        &self,
        current_state: &str,
        sleep_interval: Duration,
        current_loop_iteration_start_time: Instant,
    ) {
        let slept_time_in_millisec = current_loop_iteration_start_time.elapsed().as_millis();
        let continue_sleep = sleep_interval
            .as_millis()
            .saturating_sub(slept_time_in_millisec);
        if continue_sleep > 0 {
            // continue sleep with the remaining time for current loop iteration
            // it is to avoid too frequent polling when the secure channel state is stable
            let continue_sleep = Duration::from_millis(continue_sleep as u64);
            let message = format!(
                "poll_secure_channel_status task notified but secure channel state is '{current_state}', continue with sleep wait for {continue_sleep:?}."
            );
            logger::write_warning(message);
            tokio::time::sleep(continue_sleep).await;
        }
    }

    /// Handle provision timeout logic
    async fn handle_provision_timeout(
        &self,
        provision_start_time: &mut Instant,
        provision_timeout: &mut bool,
    ) {
        if !*provision_timeout
            && provision_start_time.elapsed().as_millis() > PROVISION_TIMEOUT_IN_MILLISECONDS
        {
            provision::provision_timeout(
                None,
                self.provision_shared_state.clone(),
                self.agent_status_shared_state.clone(),
            )
            .await;
            *provision_timeout = true;
        }
    }

    /// Handle starting event threads
    async fn handle_event_threads_start(&self, started_event_threads: bool) -> bool {
        if !started_event_threads
            && helpers::get_elapsed_time_in_millisec() > DELAY_START_EVENT_THREADS_IN_MILLISECONDS
        {
            provision::start_event_threads(self.create_event_threads_shared_state()).await;
            return true;
        }
        started_event_threads
    }

    /// Update access control rules from the key status
    /// Returns true if any rules changed
    async fn update_access_control_rules(
        &self,
        status: &KeyStatus,
        local_rule_state_tracker: &mut LocalRuleStateTracker,
    ) -> bool {
        let mut access_control_rules_changed = false;
        let wireserver_rule_id = status.get_wireserver_rule_id();
        let imds_rule_id = status.get_imds_rule_id();
        let hostga_rule_id = status.get_hostga_rule_id();
        let mut wireserver_rule_id_changed = false;
        let mut imds_rule_id_changed = false;
        let mut hostga_rule_id_changed = false;

        // Update wireserver rules
        match self
            .key_keeper_shared_state
            .update_wireserver_rule_id(wireserver_rule_id.to_string())
            .await
        {
            Ok((updated, old_wire_server_rule_id)) => {
                wireserver_rule_id_changed = updated;
                if updated {
                    logger::write_warning(format!(
                        "Wireserver rule id changed from '{old_wire_server_rule_id}' to '{wireserver_rule_id}'."
                    ));
                }
            }
            Err(e) => {
                logger::write_warning(format!("Failed to update wireserver rule id: {e}"));
            }
        }

        // Update IMDS rules
        match self
            .key_keeper_shared_state
            .update_imds_rule_id(imds_rule_id.to_string())
            .await
        {
            Ok((updated, old_imds_rule_id)) => {
                imds_rule_id_changed = updated;
                if updated {
                    logger::write_warning(format!(
                        "IMDS rule id changed from '{old_imds_rule_id}' to '{imds_rule_id}'."
                    ));
                }
            }
            Err(e) => {
                logger::write_warning(format!("Failed to update imds rule id: {e}"));
            }
        }

        // Update HostGA rules
        match self
            .key_keeper_shared_state
            .update_hostga_rule_id(hostga_rule_id.to_string())
            .await
        {
            Ok((updated, old_hostga_rule_id)) => {
                hostga_rule_id_changed = updated;
                if updated {
                    logger::write_warning(format!(
                        "HostGA rule id changed from '{old_hostga_rule_id}' to '{hostga_rule_id}'."
                    ));
                }
            }
            Err(e) => {
                logger::write_warning(format!("Failed to update HostGA rule id: {e}"));
            }
        }

        let remote_wire_server_rules = status.get_wireserver_rules();
        let wire_server_rule_id_descriptor = key::parse_rule_id_descriptor(
            remote_wire_server_rules
                .as_ref()
                .map(|item| item.id.as_str()),
        );
        // Update the desired local port based on the wire server rule ID descriptor.
        // If the wire server rule ID descriptor specifies a local proxy port, use it;
        // otherwise, use the default proxy agent port.
        if let Err(e) = self
            .agent_status_shared_state
            .set_desired_local_port(
                wire_server_rule_id_descriptor
                    .local_proxy_port
                    .unwrap_or(constants::PROXY_AGENT_PORT),
            )
            .await
        {
            logger::write_warning(format!("Failed to update desired local proxy port: {e}"));
        }
        let (wireserver_rules, wireserver_local_state_changed) = resolve_effective_rules(
            &self.rules_dir,
            remote_wire_server_rules,
            &wire_server_rule_id_descriptor,
            LocalRuleTarget::WireServer,
            &mut local_rule_state_tracker.wireserver,
            wireserver_rule_id_changed,
        )
        .await;

        let remote_imds_rules = status.get_imds_rules();
        let imds_rule_id_descriptor =
            key::parse_rule_id_descriptor(remote_imds_rules.as_ref().map(|item| item.id.as_str()));
        let (imds_rules, imds_local_state_changed) = resolve_effective_rules(
            &self.rules_dir,
            remote_imds_rules,
            &imds_rule_id_descriptor,
            LocalRuleTarget::Imds,
            &mut local_rule_state_tracker.imds,
            imds_rule_id_changed,
        )
        .await;

        let soft_audit_mode_enabled = should_enable_soft_audit(
            &wireserver_rules,
            &wire_server_rule_id_descriptor,
            &imds_rules,
            &imds_rule_id_descriptor,
        );
        if let Err(e) = self
            .agent_status_shared_state
            .set_soft_audit_mode(soft_audit_mode_enabled)
            .await
        {
            logger::write_warning(format!("Failed to set soft audit mode: {e}"));
        }

        if wireserver_rule_id_changed || wireserver_local_state_changed {
            if let Err(e) = self
                .access_control_shared_state
                .set_wireserver_rules(wireserver_rules.clone())
                .await
            {
                logger::write_error(format!("Failed to set wireserver rules: {e}"));
            }
            access_control_rules_changed = true;
        }

        if imds_rule_id_changed || imds_local_state_changed {
            if let Err(e) = self
                .access_control_shared_state
                .set_imds_rules(imds_rules.clone())
                .await
            {
                logger::write_error(format!("Failed to set imds rules: {e}"));
            }
            access_control_rules_changed = true;
        }

        // HostGA rules only come from server and do not have local rules, so only update when rule id changed
        let hostga_rules = status.get_hostga_rules();
        if hostga_rule_id_changed {
            if let Err(e) = self
                .access_control_shared_state
                .set_hostga_rules(hostga_rules.clone())
                .await
            {
                logger::write_error(format!("Failed to set HostGA rules: {e}"));
            }
            access_control_rules_changed = true;
        }

        // Write authorization rules to file if changed
        if access_control_rules_changed {
            let effective_rules = Some(AuthorizationRules {
                wireserver: wireserver_rules.clone(),
                imds: imds_rules.clone(),
                hostga: hostga_rules.clone(),
            });
            if let (
                Ok(computed_wireserver_rules),
                Ok(computed_imds_rules),
                Ok(computed_hostga_rules),
            ) = (
                self.access_control_shared_state
                    .get_wireserver_rules()
                    .await,
                self.access_control_shared_state.get_imds_rules().await,
                self.access_control_shared_state.get_hostga_rules().await,
            ) {
                let rules = AuthorizationRulesForLogging::new(
                    effective_rules,
                    ComputedAuthorizationRules {
                        wireserver: computed_wireserver_rules,
                        imds: computed_imds_rules,
                        hostga: computed_hostga_rules,
                    },
                );
                rules.write_all(&self.status_dir, constants::MAX_LOG_FILE_COUNT);
            }
        }

        access_control_rules_changed
    }

    fn create_folder_if_not_exists(&self, dir: &Path, dir_kind: &str) {
        if let Err(e) = misc_helpers::try_create_folder(dir) {
            logger::write_warning(format!(
                "{dir_kind} folder {} created failed with error {}.",
                misc_helpers::path_to_string(dir),
                e
            ));
        } else {
            logger::write(format!(
                "{dir_kind} folder {} created if not exists before.",
                misc_helpers::path_to_string(dir)
            ));
        }
    }

    /// Ensure the directory exists and has secure ACLs.
    /// If the directory does not exist, it will be created.
    fn ensure_secure_directory(&self, dir: &Path, dir_kind: &str) {
        self.create_folder_if_not_exists(dir, dir_kind);

        match acl::acl_directory(dir.to_path_buf()) {
            Ok(()) => {
                logger::write(format!(
                    "Folder {} ACLed if has not before.",
                    misc_helpers::path_to_string(dir)
                ));
            }
            Err(e) => {
                logger::write_warning(format!(
                    "Folder {} ACLed failed with error {}.",
                    misc_helpers::path_to_string(dir),
                    e
                ));
            }
        }
    }

    /// Handle key acquisition from local or server
    /// Returns true if successful, false if should continue to next iteration
    async fn handle_key_acquisition(&self, status: &KeyStatus, state: &str) -> bool {
        // check if need fetch the key
        if state != DISABLE_STATE
            && (status.keyGuid.is_none()  // key has not latched yet
            || status.keyGuid != self.key_keeper_shared_state.get_current_key_guid().await.unwrap_or(None))
        // key changed
        {
            if self.try_fetch_local_key(&status.keyGuid).await {
                return true;
            }

            // if key has not latched before, or not found, or could not read locally,
            // try fetch from server
            return self.acquire_key_from_server().await;
        }
        true
    }

    /// Try to fetch key from local storage
    /// Returns true if key was found and loaded successfully
    async fn try_fetch_local_key(&self, key_guid: &Option<String>) -> bool {
        if let Some(guid) = key_guid {
            // key latched before and search the key locally first
            match Self::fetch_local_key(&self.key_dir, guid) {
                Ok(key) => {
                    if let Err(e) = self.update_key_to_shared_state(key.clone()).await {
                        logger::write_warning(format!("Failed to update key: {e}"));
                    }

                    let message = helpers::write_startup_event(
                        "Found key details from local and ready to use.",
                        "poll_secure_channel_status",
                        "key_keeper",
                        logger::AGENT_LOGGER_KEY,
                    );
                    self.update_status_message(message, false).await;

                    provision::key_latched(self.create_event_threads_shared_state()).await;
                    return true;
                }
                Err(e) => {
                    event_logger::write_event(
                        LoggerLevel::Info,
                        format!("Failed to fetch local key details with error: {e:?}. Will try acquire the key details from Server."),
                        "poll_secure_channel_status",
                        "key_keeper",
                        logger::AGENT_LOGGER_KEY,
                    );
                }
            };
        }
        false
    }

    /// Acquire key from server, persist it, and attest it
    /// Returns true if successful, false if should continue to next iteration
    async fn acquire_key_from_server(&self) -> bool {
        let key = match key::acquire_key(&self.host, self.port).await {
            Ok(k) => k,
            Err(e) => {
                self.update_status_message(format!("Failed to acquire key details: {e:?}"), true)
                    .await;
                return false;
            }
        };

        // persist the new key to local disk
        let guid = key.guid.to_string();
        if let Err(e) = Self::store_local_key(&self.key_dir, &key) {
            self.update_status_message(format!("Failed to save key details to file: {e:?}"), true)
                .await;
            return false;
        }
        logger::write_information(format!(
            "Successfully acquired the key '{guid}' details from server and saved locally."
        ));

        // double check the key details saved correctly to local disk
        if let Err(e) = Self::check_local_key(&self.key_dir, &key) {
            self.update_status_message(
                format!("Failed to check the key '{guid}' details saved locally: {e:?}."),
                true,
            )
            .await;
            return false;
        }

        // attest the key
        match key::attest_key(&self.host, self.port, &key).await {
            Ok(()) => {
                // update in memory
                if let Err(e) = self.update_key_to_shared_state(key.clone()).await {
                    logger::write_warning(format!("Failed to update key: {e}"));
                }

                let message = helpers::write_startup_event(
                    "Successfully attest the key and ready to use.",
                    "poll_secure_channel_status",
                    "key_keeper",
                    logger::AGENT_LOGGER_KEY,
                );
                self.update_status_message(message, false).await;
                provision::key_latched(self.create_event_threads_shared_state()).await;
                true
            }
            Err(e) => {
                // attest failed, update status message, and let it retry in next iteration
                self.update_status_message(format!("Failed to attest the key: {e:?}"), true)
                    .await;
                false
            }
        }
    }

    /// Handle secure channel state change
    /// Returns true if should continue to next iteration
    async fn handle_secure_channel_state_change(
        &self,
        secure_channel_state_updated: std::result::Result<bool, crate::common::error::Error>,
        state: &str,
        status: &KeyStatus,
        redirect_policy_updated: &mut bool,
    ) -> bool {
        match secure_channel_state_updated {
            Ok(updated) => {
                if updated {
                    // secure channel state changed, update the redirect policy
                    *redirect_policy_updated = self.update_redirector_policy(status).await;

                    // customer has not enforce the secure channel state
                    if state == DISABLE_STATE {
                        let message = helpers::write_startup_event(
                            "Customer has not enforce the secure channel state.",
                            "poll_secure_channel_status",
                            "key_keeper",
                            logger::AGENT_LOGGER_KEY,
                        );
                        // Update the status message and let the provision to continue
                        self.update_status_message(message, false).await;

                        // clear key in memory for disabled state
                        if let Err(e) = self.key_keeper_shared_state.clear_key().await {
                            logger::write_warning(format!("Failed to clear key: {e}"));
                        }
                        provision::key_latched(self.create_event_threads_shared_state()).await;
                    }

                    return true;
                }
            }
            Err(e) => {
                logger::write_warning(format!("Failed to update secure channel state: {e}"));
            }
        }
        false
    }

    /// Create EventThreadsSharedState from current state
    fn create_event_threads_shared_state(&self) -> EventThreadsSharedState {
        EventThreadsSharedState {
            cancellation_token: self.cancellation_token.clone(),
            common_state: self.common_state.clone(),
            access_control_shared_state: self.access_control_shared_state.clone(),
            redirector_shared_state: self.redirector_shared_state.clone(),
            key_keeper_shared_state: self.key_keeper_shared_state.clone(),
            provision_shared_state: self.provision_shared_state.clone(),
            agent_status_shared_state: self.agent_status_shared_state.clone(),
            connection_summary_shared_state: self.connection_summary_shared_state.clone(),
        }
    }

    async fn update_key_to_shared_state(&self, key: Key) -> Result<()> {
        self.key_keeper_shared_state.update_key(key.clone()).await?;

        // update the current key guid and value to common states
        self.common_state
            .set_state(
                proxy_agent_shared::common_state::SECURE_KEY_GUID.to_string(),
                key.guid.to_string(),
            )
            .await?;
        self.common_state
            .set_state(
                proxy_agent_shared::common_state::SECURE_KEY_VALUE.to_string(),
                key.key.to_string(),
            )
            .await?;
        Ok(())
    }

    /// update the redirector/eBPF policy based on the secure channel status
    /// it should be called when the secure channel state is changed
    async fn update_redirector_policy(&self, status: &KeyStatus) -> bool {
        if !provision::is_proxy_server_provisioned(&self.provision_shared_state).await {
            logger::write_warning(
                "Proxy server is not provisioned, skipping redirector policy update.".to_string(),
            );
            return false;
        }

        // Update the local IP bind monitor only setting in the eBPF configuration map.
        // By default, we enable the local IP bind monitor only mode.
        // TODO: Will read from the KeyStatus instead of hardcoding it to true.
        if let Err(e) = redirector::update_local_ip_bind_monitor_only(
            true,
            self.redirector_shared_state.clone(),
        )
        .await
        {
            logger::write_warning(format!("Failed to update local IP bind monitor only: {e}"));
        }

        // update the redirector policy map
        if !redirector::update_wire_server_redirect_policy(
            status.get_wire_server_mode() != DISABLE_STATE,
            self.redirector_shared_state.clone(),
        )
        .await
        {
            return false;
        }
        if !redirector::update_imds_redirect_policy(
            status.get_imds_mode() != DISABLE_STATE,
            self.redirector_shared_state.clone(),
        )
        .await
        {
            return false;
        }
        if !redirector::update_hostga_redirect_policy(
            status.get_hostga_mode() != DISABLE_STATE,
            self.redirector_shared_state.clone(),
        )
        .await
        {
            return false;
        }

        true
    }

    async fn update_status_message(&self, message: String, log_to_file: bool) {
        match self
            .agent_status_shared_state
            .set_module_status_message(message.clone(), AgentStatusModule::KeyKeeper)
            .await
        {
            Ok(updated) => {
                if log_to_file && !updated {
                    // not updated, log at verbose level
                    logger::write(message);
                }
            }
            Err(e) => {
                logger::write_warning(format!("Failed to set module status message: {e}"));
            }
        }
    }

    fn should_emit_key_status_event(
        previous_message: Option<&String>,
        current_message: &str,
    ) -> bool {
        previous_message.is_none_or(|previous| previous != current_message)
    }

    fn store_local_key(key_dir: &Path, key: &Key) -> Result<()> {
        // determine if the key should be stored encrypted based on the platform
        let encrypted = cfg!(windows);

        let guid = key.guid.to_string();
        let mut key_file = key_dir.to_path_buf().join(guid);
        if encrypted {
            key_file.set_extension("encrypted");
            #[cfg(windows)]
            {
                crate::common::store_key_data(
                    &key_file,
                    serde_json::to_string(&key).map_err(|e| {
                        Error::Key(KeyErrorType::StoreLocalKey(format!(
                            "serialize key error: {e:?} "
                        )))
                    })?,
                )
            }
            #[cfg(not(windows))]
            {
                // return NotSupported error for non-windows platform
                Err(Error::Key(KeyErrorType::StoreLocalKey(
                    "Not supported to store encrypted key on non-windows platform.".to_string(),
                )))
            }
        } else {
            key_file.set_extension("key");
            misc_helpers::json_write_to_file(&key, &key_file).map_err(|e| {
                Error::Key(KeyErrorType::StoreLocalKey(format!(
                    "json_write_to_file '{}' failed {}",
                    key_file.display(),
                    e
                )))
            })?;

            #[cfg(not(windows))]
            {
                // set the file permissions to 600 for non-windows platform
                proxy_agent_shared::linux::set_file_permissions(&key_file, 0o600).map_err(|e| {
                    Error::Key(KeyErrorType::StoreLocalKey(format!(
                        "set_file_permissions '{}' failed {}",
                        key_file.display(),
                        e
                    )))
                })?;
            }

            Ok(())
        }
    }

    fn fetch_local_key(key_dir: &Path, key_guid: &str) -> Result<Key> {
        let encrypted = cfg!(windows);
        let mut key_file = key_dir.join(key_guid);
        if encrypted {
            key_file.set_extension("encrypted");
        } else {
            key_file.set_extension("key");
        }
        #[cfg(all(windows, test))]
        let key_file_exists =
            key_file.exists() || (encrypted && crate::common::has_mock_key_data(&key_file));
        #[cfg(not(all(windows, test)))]
        let key_file_exists = key_file.exists();
        if !key_file_exists {
            // guid.key file does not exist locally
            return Err(Error::Key(
                crate::common::error::KeyErrorType::FetchLocalKey(format!(
                    "Key file '{}' does not exist locally.",
                    key_file.display()
                )),
            ));
        }

        let key_data = if encrypted {
            #[cfg(not(windows))]
            {
                // return NotSupported error for non-windows platform
                return Err(Error::Key(KeyErrorType::FetchLocalKey(
                    "Not supported to fetch encrypted key on non-windows platform.".to_string(),
                )));
            }
            #[cfg(windows)]
            {
                crate::common::fetch_key_data(&key_file)?
            }
        } else {
            fs::read_to_string(&key_file).map_err(|e| {
                Error::Io(format!("read key file '{}' failed", key_file.display()), e)
            })?
        };

        serde_json::from_str::<Key>(&key_data).map_err(|e| {
            Error::Key(crate::common::error::KeyErrorType::FetchLocalKey(format!(
                "Parse key data with error: {e}"
            )))
        })
    }

    // key was saved locally correctly before
    // check the key file found and its guid and key value are corrected
    fn check_local_key(key_dir: &Path, key: &Key) -> Result<()> {
        let guid = key.guid.to_string();
        let local_key = Self::fetch_local_key(key_dir, &guid)?;

        if local_key.guid == key.guid && local_key.key == key.key {
            Ok(())
        } else {
            // guid.key file found but guid or key value is not matched
            Err(Error::Key(
                crate::common::error::KeyErrorType::CheckLocalKey(
                    "Local key guid or key value is not matched.".to_string(),
                ),
            ))
        }
    }

    /// Stop the key keeper task
    async fn stop(&self) {
        if let Err(e) = self
            .agent_status_shared_state
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::KeyKeeper)
            .await
        {
            logger::write_warning(format!(
                "Failed to set key_keeper module state to 'Stopped' with error: {e} "
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::key::{AuthorizationItem, Key, RuleIdDescriptor};
    use super::local_rules;
    use crate::key_keeper::KeyKeeper;
    use crate::key_keeper::{self, should_enable_soft_audit};
    use crate::proxy_agent_status::ProxyAgentStatusTask;
    use crate::runtime_coordinator::set_fallback_reason_for_soft_audit;
    use crate::shared_state::agent_status_wrapper::AgentStatusModule;
    use crate::shared_state::SharedState;
    use base64::{engine::general_purpose, Engine as _};
    use proxy_agent_shared::misc_helpers;
    use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;
    use proxy_agent_shared::server_mock;
    use std::env;
    use std::fs;
    use std::time::Duration;
    use tokio_util::sync::CancellationToken;

    fn authorization_item(mode: &str) -> Option<AuthorizationItem> {
        Some(AuthorizationItem {
            defaultAccess: "deny".to_string(),
            mode: mode.to_string(),
            id: "test-rule-id".to_string(),
            rules: None,
        })
    }

    fn rule_id_descriptor(enable_soft_audit: bool) -> RuleIdDescriptor {
        RuleIdDescriptor {
            logical_id: "test-rule-id".to_string(),
            use_local_file_rules: false,
            enable_soft_audit,
            local_proxy_port: None,
        }
    }

    fn key_status_with_wireserver_local_proxy_port(local_proxy_port: u16) -> super::key::KeyStatus {
        let encoded_rule_id = general_purpose::STANDARD.encode(
            serde_json::json!({
                "id": "wire-server-rule",
                "useLocalFileRules": false,
                "enableSoftAudit": false,
                "localProxyPort": local_proxy_port
            })
            .to_string(),
        );
        serde_json::from_value(serde_json::json!({
            "authorizationScheme": "Azure-HMAC-SHA256",
            "keyDeliveryMethod": "http",
            "keyGuid": null,
            "requiredClaimsHeaderPairs": [],
            "secureChannelState": "wireserver",
            "secureChannelEnabled": true,
            "version": "2.0",
            "authorizationRules": {
                "wireserver": {
                    "defaultAccess": "deny",
                    "mode": "enforce",
                    "id": encoded_rule_id,
                    "rules": null
                }
            }
        }))
        .unwrap()
    }

    #[tokio::test]
    async fn missing_status_directory_allows_rule_export() {
        let temp_test_path =
            env::temp_dir().join(format!("gpa-status-directory-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&temp_test_path).unwrap();
        let task_path = temp_test_path.clone();
        let outcome = tokio::spawn(async move {
            let shared_state = SharedState::start_all();
            let status_dir = task_path.join("missing").join("logs");
            let key_keeper = KeyKeeper::new(
                "127.0.0.1".to_string(),
                0,
                task_path.join("keys"),
                status_dir.clone(),
                Duration::from_secs(1),
                &shared_state,
            );

            assert!(!status_dir.try_exists().unwrap());
            key_keeper.create_folder_if_not_exists(&key_keeper.status_dir, "status");
            assert!(status_dir.is_dir());

            let status = key_status_with_wireserver_local_proxy_port(3080);
            let mut tracker = local_rules::LocalRuleStateTracker::default();
            assert!(
                key_keeper
                    .update_access_control_rules(&status, &mut tracker)
                    .await
            );
            let snapshots = misc_helpers::search_files(
                &status_dir,
                &regex::Regex::new(r"^AuthorizationRules_.*\.json$").unwrap(),
            )
            .unwrap();
            assert_eq!(1, snapshots.len());
            let _: crate::proxy::authorization_rules::AuthorizationRulesForLogging =
                serde_json::from_slice(&fs::read(&snapshots[0]).unwrap()).unwrap();

            shared_state.cancel_cancellation_token();
            drop(key_keeper);
            drop(shared_state);
        })
        .await;
        fs::remove_dir_all(&temp_test_path).unwrap();
        outcome.unwrap();
    }

    #[tokio::test]
    async fn local_proxy_port_change_updates_access_control_rules() {
        let mut temp_test_path = env::temp_dir();
        temp_test_path.push("local_proxy_port_change_updates_access_control_rules");
        _ = fs::remove_dir_all(&temp_test_path);
        let key_dir = temp_test_path.join("keys");
        let status_dir = temp_test_path.join("logs");
        misc_helpers::try_create_folder(&key_dir).unwrap();
        misc_helpers::try_create_folder(&status_dir).unwrap();

        let shared_state = SharedState::start_all();
        let key_keeper = KeyKeeper::new(
            "127.0.0.1".to_string(),
            0,
            key_dir,
            status_dir,
            Duration::from_secs(1),
            &shared_state,
        );
        let mut tracker = local_rules::LocalRuleStateTracker::default();
        let runtime_status = shared_state
            .get_agent_status_shared_state()
            .subscribe_runtime_status();

        let initial_status = key_status_with_wireserver_local_proxy_port(3080);
        assert!(
            key_keeper
                .update_access_control_rules(&initial_status, &mut tracker)
                .await,
            "the initial rule descriptor must be treated as changed"
        );
        assert_eq!(3080, runtime_status.borrow().desired_local_port);
        assert!(
            !key_keeper
                .update_access_control_rules(&initial_status, &mut tracker)
                .await,
            "an unchanged local proxy port must not trigger a rule update"
        );

        let updated_status = key_status_with_wireserver_local_proxy_port(3081);
        assert!(
            key_keeper
                .update_access_control_rules(&updated_status, &mut tracker)
                .await,
            "a changed local proxy port must trigger a rule update"
        );
        assert_eq!(3081, runtime_status.borrow().desired_local_port);

        shared_state.cancel_cancellation_token();
        _ = fs::remove_dir_all(&temp_test_path);
    }

    #[test]
    fn should_enable_soft_audit_test() {
        let enabled_descriptor = rule_id_descriptor(true);
        let disabled_descriptor = rule_id_descriptor(false);
        let audit_rules = authorization_item("Audit");
        let mixed_case_audit_rules = authorization_item("aUdIt");
        let enforce_rules = authorization_item("enforce");
        let disabled_rules = authorization_item("disabled");

        assert!(should_enable_soft_audit(
            &audit_rules,
            &enabled_descriptor,
            &enforce_rules,
            &disabled_descriptor,
        ));
        assert!(should_enable_soft_audit(
            &enforce_rules,
            &disabled_descriptor,
            &audit_rules,
            &enabled_descriptor,
        ));
        assert!(should_enable_soft_audit(
            &mixed_case_audit_rules,
            &enabled_descriptor,
            &disabled_rules,
            &disabled_descriptor,
        ));
        assert!(!should_enable_soft_audit(
            &audit_rules,
            &disabled_descriptor,
            &audit_rules,
            &disabled_descriptor,
        ));
        assert!(!should_enable_soft_audit(
            &enforce_rules,
            &enabled_descriptor,
            &audit_rules,
            &disabled_descriptor,
        ));
        assert!(!should_enable_soft_audit(
            &disabled_rules,
            &enabled_descriptor,
            &enforce_rules,
            &enabled_descriptor,
        ));
        assert!(!should_enable_soft_audit(
            &None,
            &enabled_descriptor,
            &audit_rules,
            &disabled_descriptor,
        ));
        assert!(!should_enable_soft_audit(
            &audit_rules,
            &disabled_descriptor,
            &None,
            &enabled_descriptor,
        ));
        assert!(!should_enable_soft_audit(
            &None,
            &enabled_descriptor,
            &None,
            &enabled_descriptor,
        ));
    }

    #[tokio::test]
    async fn wire_server_soft_audit_status_updates_gpa_status() {
        let mut temp_test_path = env::temp_dir();
        temp_test_path.push("wire_server_soft_audit_status_updates_gpa_status");
        _ = fs::remove_dir_all(&temp_test_path);

        let encoded_rule_id = general_purpose::STANDARD.encode(
            r#"{"id":"wire-server-rule","useLocalFileRules":false,"enableSoftAudit":true}"#,
        );
        let status_response = serde_json::json!({
            "authorizationScheme": "Azure-HMAC-SHA256",
            "keyDeliveryMethod": "http",
            "keyGuid": "",
            "requiredClaimsHeaderPairs": ["isRoot"],
            "secureChannelState": "wireserver",
            "secureChannelEnabled": true,
            "version": "2.0",
            "authorizationRules": {
                "wireserver": {
                    "defaultAccess": "deny",
                    "mode": "Audit",
                    "id": encoded_rule_id,
                    "rules": null
                },
                "imds": {
                    "defaultAccess": "allow",
                    "mode": "enforce",
                    "id": "imds-rule",
                    "rules": null
                }
            }
        })
        .to_string();

        let shared_state = SharedState::start_all();
        let cancellation_token = shared_state.get_cancellation_token();
        let ip = "127.0.0.1";
        let port = server_mock::start_with_secure_channel_status(
            ip.to_string(),
            0,
            cancellation_token.clone(),
            status_response,
        )
        .await
        .unwrap();

        let key_keeper = KeyKeeper::new(
            ip.to_string(),
            port,
            temp_test_path.join("keys"),
            temp_test_path.join("logs"),
            Duration::from_secs(1),
            &shared_state,
        );
        let status = super::key::get_status(ip, port).await.unwrap();
        let mut local_rule_state_tracker = local_rules::LocalRuleStateTracker::default();
        assert!(
            key_keeper
                .update_access_control_rules(&status, &mut local_rule_state_tracker)
                .await
        );

        let agent_status_shared_state = shared_state.get_agent_status_shared_state();
        assert!(agent_status_shared_state
            .get_soft_audit_mode()
            .await
            .unwrap());

        agent_status_shared_state
            .set_module_status_message(
                "redirector failed to start".to_string(),
                AgentStatusModule::Redirector,
            )
            .await
            .unwrap();
        agent_status_shared_state
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
            .await
            .unwrap();
        agent_status_shared_state
            .set_module_status_message(
                "proxy listener failed to start".to_string(),
                AgentStatusModule::ProxyServer,
            )
            .await
            .unwrap();
        agent_status_shared_state
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::ProxyServer)
            .await
            .unwrap();

        set_fallback_reason_for_soft_audit(&agent_status_shared_state).await;
        let aggregate_status = ProxyAgentStatusTask::get_proxy_agent_aggregate_status(
            &agent_status_shared_state,
            &shared_state.get_key_keeper_shared_state(),
            &shared_state.get_connection_summary_shared_state(),
        )
        .await;
        let audit_fallback = aggregate_status
            .proxyAgentStatus
            .auditFallback
            .expect("soft audit fallback should be reported");
        assert!(audit_fallback.fallbacked);
        assert!(audit_fallback.reason.contains("redirector failed to start"));
        assert!(audit_fallback
            .reason
            .contains("proxy listener failed to start"));

        cancellation_token.cancel();
        _ = fs::remove_dir_all(&temp_test_path);
    }

    #[tokio::test]
    async fn check_local_key_test() {
        let mut temp_test_path = env::temp_dir();
        let logger_key = "check_local_key_test";
        temp_test_path.push(logger_key);
        // clean up and ignore the clean up errors
        _ = fs::remove_dir_all(&temp_test_path);
        _ = misc_helpers::try_create_folder(&temp_test_path);

        let key_str = r#"{
            "authorizationScheme": "Azure-HMAC-SHA256",        
            "guid": "9cf81e97-0316-4ad3-94a7-8ccbdee8ccbf",        
            "issued": "2021-05-05T 12:00:00Z",        
            "key": "4A404E635266556A586E3272357538782F413F4428472B4B6250645367566B59"        
        }"#;
        let key: Key = serde_json::from_str(key_str).unwrap();

        KeyKeeper::store_local_key(&temp_test_path, &key).unwrap();
        assert!(KeyKeeper::check_local_key(&temp_test_path, &key).is_ok());
        let local_key = KeyKeeper::fetch_local_key(&temp_test_path, &key.guid).unwrap();
        assert_eq!(
            key.key, local_key.key,
            "Key value should be matched without encrypted."
        );

        _ = fs::remove_dir_all(&temp_test_path);
    }

    #[tokio::test]
    async fn poll_secure_channel_status_tests() {
        let mut temp_test_path = env::temp_dir();
        temp_test_path.push("poll_secure_channel_status_tests");
        let mut status_dir = temp_test_path.to_path_buf();
        status_dir.push("Logs");
        let mut keys_dir = temp_test_path.to_path_buf();
        keys_dir.push("Keys");

        // clean up and ignore the clean up errors
        match fs::remove_dir_all(&temp_test_path) {
            Ok(_) => {}
            Err(e) => {
                eprintln!("Failed to remove_dir_all with error {}.", e);
            }
        }
        #[cfg(windows)]
        crate::common::clear_mock_key_data(&keys_dir);

        let cancellation_token = CancellationToken::new();
        // start wire_server listener
        let ip = "127.0.0.1";
        let port = 8081u16;
        let port = server_mock::start(ip.to_string(), port, cancellation_token.clone())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        // start with disabled secure channel state
        server_mock::set_secure_channel_state(false);

        // start poll_secure_channel_status
        let cloned_keys_dir = keys_dir.to_path_buf();
        let key_keeper = KeyKeeper {
            host: ip.to_string(),
            port,
            key_dir: cloned_keys_dir.clone(),
            rules_dir: local_rules::get_rules_dir_from_key_dir(&cloned_keys_dir),
            status_dir: cloned_keys_dir.clone(),
            interval: Duration::from_millis(10),
            cancellation_token: cancellation_token.clone(),
            key_keeper_shared_state: key_keeper::KeyKeeperSharedState::start_new(),
            common_state: key_keeper::CommonState::start_new(cancellation_token.clone()),
            redirector_shared_state: key_keeper::RedirectorSharedState::start_new(),
            provision_shared_state: key_keeper::ProvisionSharedState::start_new(),
            agent_status_shared_state: key_keeper::AgentStatusSharedState::start_new(),
            access_control_shared_state: key_keeper::AccessControlSharedState::start_new(),
            connection_summary_shared_state: key_keeper::ConnectionSummarySharedState::start_new(),
        };

        tokio::spawn({
            let key_keeper = key_keeper.clone();
            async move {
                key_keeper.poll_secure_channel_status().await;
            }
        });

        for _ in [0; 5] {
            // wait poll_secure_channel_status run at least one loop
            tokio::time::sleep(Duration::from_millis(100)).await;
            if keys_dir.exists() {
                break;
            }
        }

        #[cfg(windows)]
        let key_file_count = crate::common::mock_key_data_count(&keys_dir);
        #[cfg(not(windows))]
        let key_file_count = misc_helpers::get_files(&keys_dir).unwrap().len();
        assert!(
            key_file_count == 0,
            "Should not write key file at disable secure channel state"
        );

        // set secure channel state to running
        server_mock::set_secure_channel_state(true);
        // wait poll_secure_channel_status run at least one loop
        tokio::time::sleep(Duration::from_millis(100)).await;
        #[cfg(windows)]
        let key_file_count = crate::common::mock_key_data_count(&keys_dir);
        #[cfg(not(windows))]
        let key_file_count = misc_helpers::get_files(&keys_dir).unwrap().len();
        assert_eq!(
            1, key_file_count,
            "Should write key file at running secure channel state"
        );

        // stop poll
        cancellation_token.cancel();

        // clean up and ignore the clean up errors
        _ = fs::remove_dir_all(&temp_test_path);
        #[cfg(windows)]
        crate::common::clear_mock_key_data(&keys_dir);
    }

    #[test]
    fn should_emit_key_status_event_tests() {
        let current_message = "Got key status successfully: status-a.";
        assert!(
            KeyKeeper::should_emit_key_status_event(None, current_message),
            "Should emit event when previous message is None."
        );

        let previous_message = "Got key status successfully: status-a.".to_string();
        assert!(
            !KeyKeeper::should_emit_key_status_event(Some(&previous_message), &previous_message,),
            "Should not emit event when previous message is the same as current message."
        );

        let previous_message = "Got key status successfully: status-a.".to_string();
        let current_message = "Got key status successfully: status-b.";
        assert!(
            KeyKeeper::should_emit_key_status_event(Some(&previous_message), current_message,),
            "Should emit event when previous message is different from current message."
        );
    }
}
