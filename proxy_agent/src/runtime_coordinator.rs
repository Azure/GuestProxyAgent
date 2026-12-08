// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! Manages the proxy server and redirector as one runtime pair.
//! Listener status is per port; the aggregate follows the desired local port.
//! Same-port restarts join the previous runtime before reuse.
//! Failed replacement startup stops redirection before retiring the previous listener.
//! The last selected port survives runtime cleanup to distinguish stops from port changes.

use crate::common::{constants, logger};
use crate::provision;
use crate::proxy::proxy_server::ProxyServer;
use crate::redirector::{self, Redirector};
use crate::shared_state::agent_status_wrapper::{
    AgentStatusModule, AgentStatusSharedState, RuntimeStatusSnapshot,
};
use crate::shared_state::SharedState;
use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;
use std::thread::JoinHandle as ThreadJoinHandle;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const RECONCILE_INTERVAL: Duration = Duration::from_secs(1);
const STARTING_TIMEOUT: Duration = Duration::from_secs(60);

/// Policy for managing the runtime pair based on soft audit status changes.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PairAction {
    /// No action is required for the pair.
    None,
    /// Start both modules in the pair.
    StartPair,
    /// Stop both modules in the pair.
    StopPairForSoftAudit,
}

fn evaluate_status(
    status: &RuntimeStatusSnapshot,
    previous_soft_audit_enabled: bool,
) -> PairAction {
    if status.both_running() {
        // If both modules are running, we don't need to take any action.
        return PairAction::None;
    }

    if status.soft_audit_enabled {
        // If soft audit is enabled and either module is stopped, we should stop the pair.
        PairAction::StopPairForSoftAudit
    } else if previous_soft_audit_enabled {
        // Restart once when soft audit changes from enabled to disabled.
        PairAction::StartPair
    } else {
        PairAction::None
    }
}

fn should_reconcile_proxy_port(
    status: &RuntimeStatusSnapshot,
    last_selected_local_port: Option<u16>,
) -> bool {
    match last_selected_local_port {
        Some(local_port) => local_port != status.desired_local_port,
        None => status.desired_local_port != constants::PROXY_AGENT_PORT,
    }
}

pub(crate) async fn set_fallback_reason_for_soft_audit(
    agent_status_shared_state: &AgentStatusSharedState,
) {
    let mut fallback_reason = String::new();
    let proxy_agent_detail_status = agent_status_shared_state
        .get_module_status(AgentStatusModule::Redirector)
        .await;
    if proxy_agent_detail_status.status == ModuleState::STOPPED {
        fallback_reason.push_str(&proxy_agent_detail_status.message);
        fallback_reason.push_str("\r\n");
    }

    let proxy_agent_detail_status = agent_status_shared_state
        .get_module_status(AgentStatusModule::ProxyServer)
        .await;
    if proxy_agent_detail_status.status == ModuleState::STOPPED {
        fallback_reason.push_str(&proxy_agent_detail_status.message);
        fallback_reason.push_str("\r\n");
    }

    if !fallback_reason.is_empty() {
        if let Err(e) = agent_status_shared_state
            .set_fallback_reason(Some(fallback_reason))
            .await
        {
            logger::write_error(format!("Failed to set fallback reason: {e}"));
        }
    }
}

/// Checks if the starting of a module has timed out based on its state and the time it has been in the STARTING state.
fn starting_timed_out(
    state: &ModuleState,
    starting_since: &mut Option<Instant>,
    now: Instant,
    time_out_duration: Duration,
) -> bool {
    if state != &ModuleState::STARTING {
        *starting_since = None;
        return false;
    }

    let started = starting_since.get_or_insert(now);
    now.duration_since(*started) >= time_out_duration
}

struct ProxyServerRuntime {
    local_port: u16,
    cancellation_token: CancellationToken,
    /// Cancelled to approve provisioning notifications: immediately for initial startup,
    /// or when a replacement runtime is selected after attempting policy updates.
    listener_committed: CancellationToken,
    thread: Option<ThreadJoinHandle<()>>,
}

struct RedirectorRuntime {
    cancellation_token: CancellationToken,
    start_task: JoinHandle<crate::common::result::Result<()>>,
}

pub struct RuntimeCoordinator {
    shared_state: SharedState,
    last_selected_local_port: Option<u16>,
    proxy_server_runtime: Option<ProxyServerRuntime>,
    redirector_runtime: Option<RedirectorRuntime>,
    /// Tracks when the proxy server entered the STARTING state.
    proxy_starting_since: Option<Instant>,
    /// Tracks when the redirector entered the STARTING state.
    redirector_starting_since: Option<Instant>,
}

impl RuntimeCoordinator {
    pub fn start(shared_state: SharedState) -> JoinHandle<()> {
        tokio::spawn(async move {
            Self {
                shared_state,
                last_selected_local_port: None,
                proxy_server_runtime: None,
                redirector_runtime: None,
                proxy_starting_since: None,
                redirector_starting_since: None,
            }
            .run()
            .await;
        })
    }

    async fn run(&mut self) {
        let service_cancellation_token = self.shared_state.get_cancellation_token();
        let mut runtime_status_rx = self
            .shared_state
            .get_agent_status_shared_state()
            .subscribe_runtime_status();
        // Initialize the previous soft audit enabled flag to false.
        let mut previous_soft_audit_enabled = false;

        if !service_cancellation_token.is_cancelled() {
            // Start both the proxy server and redirector initially.
            // Start the proxy server with the default local port during service provisioning.
            // If the customer chooses a different port, it will be updated later.
            self.start_proxy_server(constants::PROXY_AGENT_PORT).await;
            self.start_redirector().await;
        }

        loop {
            tokio::select! {
                _ = service_cancellation_token.cancelled() => break,
                result = runtime_status_rx.changed() => {
                    if result.is_err() {
                        logger::write_warning(
                            "Runtime status publisher stopped; stopping managed modules."
                                .to_string(),
                        );
                        break;
                    }
                }
                _ = tokio::time::sleep(RECONCILE_INTERVAL) => {}
            }

            if service_cancellation_token.is_cancelled() {
                break;
            }

            let status = runtime_status_rx.borrow_and_update().clone();

            if should_reconcile_proxy_port(&status, self.last_selected_local_port) {
                let listener_reconciled = self
                    .handoff_proxy_server(
                        status.desired_local_port,
                        status.redirector_state == ModuleState::RUNNING,
                    )
                    .await;
                if listener_reconciled && status.redirector_state != ModuleState::RUNNING {
                    // A STARTING redirector was created with the previous port. This call first
                    // cancels and cleans it up, then starts a new redirector with the current
                    // ProxyServerRuntime port.
                    self.start_redirector().await;
                }
                continue;
            }

            // Handle any starting timeouts for the proxy server and redirector.
            if self.handle_starting_timeouts(&status).await {
                // If any starting timeouts were handled, skip the rest of the reconciliation loop.
                continue;
            }

            // Only reconcile the runtime pair if both modules are at their ultimate state.
            // This ensures that we only take actions when both the proxy server and redirector have reached a stable state,
            // it prevents premature actions based on transient states.
            if status.both_at_ultimate_state() {
                match evaluate_status(&status, previous_soft_audit_enabled) {
                    PairAction::None => {}
                    PairAction::StartPair => {
                        self.start_pair(&status).await;
                    }
                    PairAction::StopPairForSoftAudit => {
                        self.stop_pair(&status).await;
                    }
                }
                previous_soft_audit_enabled = status.soft_audit_enabled;
            }
        }

        // Stop the runtime pair before exiting the run.
        self.stop_redirector("RuntimeCoordinator stopping Redirector".to_string())
            .await;
        self.stop_proxy_server("RuntimeCoordinator stopping ProxyServer".to_string())
            .await;
    }

    async fn handle_starting_timeouts(&mut self, status: &RuntimeStatusSnapshot) -> bool {
        let mut handled_timed_out = false;
        let now = Instant::now();
        if starting_timed_out(
            &status.proxy_server_state,
            &mut self.proxy_starting_since,
            now,
            STARTING_TIMEOUT,
        ) {
            logger::write_warning(format!(
                    "ProxyServer remained in STARTING for {STARTING_TIMEOUT:?}; treating it as stopped."
                ));
            handled_timed_out = true;
            self.proxy_starting_since = None;
            self.stop_proxy_server(
                "RuntimeCoordinator stopped ProxyServer due to timeout".to_string(),
            )
            .await;
        }
        if starting_timed_out(
            &status.redirector_state,
            &mut self.redirector_starting_since,
            now,
            STARTING_TIMEOUT,
        ) {
            logger::write_warning(format!(
                "Redirector remained in STARTING for {STARTING_TIMEOUT:?}; treating it as stopped."
            ));
            handled_timed_out = true;
            self.redirector_starting_since = None;
            self.stop_redirector(
                "RuntimeCoordinator stopped Redirector due to timeout".to_string(),
            )
            .await;
        }
        handled_timed_out
    }

    /// Starts the runtime pair, including the proxy server and redirector, if they are not already running.
    async fn start_pair(&mut self, status: &RuntimeStatusSnapshot) {
        if status.proxy_server_state != ModuleState::RUNNING {
            self.start_proxy_server(status.desired_local_port).await;
        }
        if status.redirector_state != ModuleState::RUNNING {
            self.start_redirector().await;
        }
    }

    /// Starts the proxy server if it is not already running.
    async fn start_proxy_server(&mut self, local_port: u16) {
        self.stop_proxy_server(
            "RuntimeCoordinator cleanup Stopped ProxyServer state before its startup".to_string(),
        )
        .await;

        // Start the proxy server runtime with the specified local port and
        // do not wait for its startup to complete.
        let (proxy_server_runtime, _) = self.start_proxy_runtime(local_port, None).await;
        self.proxy_server_runtime = Some(proxy_server_runtime);
        self.last_selected_local_port = Some(local_port);

        // set the starting time to track potential starting timeouts
        self.proxy_starting_since = Some(Instant::now());
    }

    /// Starts the redirector if it is not already running.
    async fn start_redirector(&mut self) {
        self.stop_redirector(
            "RuntimeCoordinator cleanup Stopped Redirector state before its startup".to_string(),
        )
        .await;

        let agent_status = self.shared_state.get_agent_status_shared_state();
        if let Err(e) = agent_status
            .set_module_state(ModuleState::STARTING, AgentStatusModule::Redirector)
            .await
        {
            logger::write_warning(format!(
                "Failed to mark Redirector as starting before runtime pair startup: {e}"
            ));
        }

        let redirector_cancellation_token =
            self.shared_state.get_cancellation_token().child_token();
        let local_port = self
            .proxy_server_runtime
            .as_ref()
            .map_or(constants::PROXY_AGENT_PORT, |runtime| runtime.local_port);
        let redirector = Redirector::new(
            local_port,
            &self.shared_state,
            redirector_cancellation_token.clone(),
        );
        let redirector_task = tokio::spawn(async move { redirector.start().await });
        self.redirector_runtime = Some(RedirectorRuntime {
            cancellation_token: redirector_cancellation_token,
            start_task: redirector_task,
        });

        // set the starting time to track potential starting timeouts
        self.redirector_starting_since = Some(Instant::now());
    }

    /// Stops the pair due to other module stopped.
    /// It ensures that both components are properly stopped before returning.
    async fn stop_pair(&mut self, status: &RuntimeStatusSnapshot) {
        // Preserve the original failure before stopping its healthy partner.
        set_fallback_reason_for_soft_audit(&self.shared_state.get_agent_status_shared_state())
            .await;

        if status.redirector_state == ModuleState::RUNNING {
            self.stop_redirector(
                "RuntimeCoordinator stopped Redirector due to other module stopped".to_string(),
            )
            .await;
        }

        if status.proxy_server_state == ModuleState::RUNNING {
            self.stop_proxy_server(
                "RuntimeCoordinator stopped ProxyServer due to other module stopped".to_string(),
            )
            .await;
        }
    }

    /// It ensures that the redirector is properly stopped before returning.
    /// It also sets the appropriate status message in the agent status shared state.
    /// Returns `true` if the redirector was successfully stopped, `false` otherwise.
    async fn stop_redirector(&mut self, message: String) -> bool {
        // Attempt to stop the redirector by cancelling its startup task and awaiting its completion.
        let startup_error = if let Some(runtime) = self.redirector_runtime.take() {
            runtime.cancellation_token.cancel();
            match runtime.start_task.await {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(format!(
                    "Redirector startup cancellation cleanup failed: {e}"
                )),
                Err(e) => Some(format!("Redirector start task failed while stopping: {e}")),
            }
        } else {
            None
        };
        let stop_result = redirector::close(
            self.shared_state.get_redirector_shared_state(),
            self.shared_state.get_agent_status_shared_state(),
        )
        .await;

        // Determine if the redirector was successfully stopped based on startup error and stop result.
        let stopped = startup_error.is_none() && stop_result.is_ok();
        let message = if let Some(error) = startup_error {
            logger::write_error(error.clone());
            format!("{message}. - {error}")
        } else {
            message
        };
        let message = match stop_result {
            Ok(()) => message,
            Err(e) => {
                logger::write_error(format!("Failed to stop Redirector: {e}"));
                format!("{message}. - Failed to stop Redirector: {e}")
            }
        };
        if let Err(e) = self
            .shared_state
            .get_agent_status_shared_state()
            .set_module_status_message(message, AgentStatusModule::Redirector)
            .await
        {
            logger::write_warning(format!(
                "Failed to set Redirector module status message: {e}"
            ));
        }
        stopped
    }

    /// It ensures that the proxy server is properly stopped before returning.
    /// It also sets the appropriate status message in the agent status shared state.
    async fn stop_proxy_server(&mut self, message: String) {
        if let Some(runtime) = self.proxy_server_runtime.take() {
            let local_port = runtime.local_port;
            self.stop_proxy_runtime(runtime).await;

            if let Err(e) = self
                .shared_state
                .get_agent_status_shared_state()
                .set_module_status_message(message, AgentStatusModule::ProxyListener(local_port))
                .await
            {
                logger::write_warning(format!(
                    "Failed to set ProxyServer module status message: {e}"
                ));
            }
        }
    }

    /// Returns ownership for cleanup and whether awaited listener startup succeeded.
    async fn start_proxy_runtime(
        &self,
        local_port: u16,
        startup_timeout: Option<Duration>,
    ) -> (ProxyServerRuntime, bool) {
        let agent_status = self.shared_state.get_agent_status_shared_state();
        if let Err(e) = agent_status
            .set_module_state(
                ModuleState::STARTING,
                AgentStatusModule::ProxyListener(local_port),
            )
            .await
        {
            logger::write_warning(format!("Failed to mark proxy listener as starting: {e}"));
        }
        if let Err(e) = agent_status
            .set_module_status_message(
                format!("Starting proxy listener on port {local_port}."),
                AgentStatusModule::ProxyListener(local_port),
            )
            .await
        {
            logger::write_warning(format!("Failed to set listener startup message: {e}"));
        }
        let cancellation_token = self.shared_state.get_cancellation_token().child_token();
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (proxy_server, listener_committed) = ProxyServer::new_managed(
            local_port,
            &self.shared_state,
            cancellation_token.clone(),
            Some(ready_tx),
        );
        if startup_timeout.is_none() {
            listener_committed.cancel();
        }
        let thread = match proxy_server.start_on_dedicated_runtime() {
            Ok(thread) => Some(thread),
            Err(e) => {
                let message = format!(
                    "Failed to start the proxy server runtime thread on port {local_port}: {e}"
                );
                logger::write_error(message.clone());
                if let Err(e) = agent_status
                    .set_module_status_message(
                        message,
                        AgentStatusModule::ProxyListener(local_port),
                    )
                    .await
                {
                    logger::write_warning(format!("Failed to set listener startup failure: {e}"));
                }
                if let Err(e) = agent_status
                    .set_module_state(
                        ModuleState::STOPPED,
                        AgentStatusModule::ProxyListener(local_port),
                    )
                    .await
                {
                    logger::write_warning(format!("Failed to mark proxy listener as stopped: {e}"));
                }
                None
            }
        };

        let runtime = ProxyServerRuntime {
            local_port,
            cancellation_token,
            listener_committed,
            thread,
        };

        let mut ready = false;
        if let Some(timeout) = startup_timeout {
            match tokio::time::timeout(timeout, ready_rx).await {
                Ok(Ok(Ok(()))) => {
                    ready = true;
                    logger::write_information(format!(
                        "Proxy listener on port {local_port} is ready."
                    ));
                }
                Ok(Ok(Err(e))) => {
                    logger::write_error(format!(
                        "Failed to start proxy listener on port {local_port}: {e}"
                    ));
                }
                Ok(Err(e)) => {
                    logger::write_error(format!(
                        "Proxy listener on port {local_port} stopped before reporting readiness: {e}"
                    ));
                }
                Err(_) => {
                    logger::write_error(format!(
                        "Timed out waiting for proxy listener on port {local_port} to become ready."
                    ));
                }
            }
        }

        (runtime, ready)
    }

    async fn stop_proxy_runtime(&self, runtime: ProxyServerRuntime) {
        let local_port = runtime.local_port;
        runtime.cancellation_token.cancel();
        if let Some(thread) = runtime.thread {
            match tokio::task::spawn_blocking(move || thread.join()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => {
                    logger::write_warning("Proxy server runtime thread panicked.".to_string());
                }
                Err(e) => {
                    logger::write_warning(format!(
                        "Failed to join the proxy server runtime thread: {e}"
                    ));
                }
            }
        }
        if let Err(e) = self
            .shared_state
            .get_agent_status_shared_state()
            .set_module_state(
                ModuleState::STOPPED,
                AgentStatusModule::ProxyListener(local_port),
            )
            .await
        {
            logger::write_warning(format!("Failed to mark proxy listener as stopped: {e}"));
        }
    }

    /// Selects the requested port; failed startup stops interception before retiring the old listener.
    async fn handoff_proxy_server(
        &mut self,
        new_port: u16,
        redirector_ready_for_policy_update: bool,
    ) -> bool {
        let old_port: Option<u16> = self
            .proxy_server_runtime
            .as_ref()
            .map(|runtime| runtime.local_port);
        if old_port == Some(new_port) {
            // The requested port is the same as the old port, so we just update the last selected local port.
            // It is a no-op in terms of starting a new listener, as the requested port is already in use.
            self.last_selected_local_port = Some(new_port);

            return self
                .shared_state
                .get_agent_status_shared_state()
                .get_module_status(AgentStatusModule::ProxyListener(new_port))
                .await
                .status
                == ModuleState::RUNNING;
        }

        match old_port {
            Some(old_port) => logger::write_warning(format!(
                "Starting proxy listener handoff from port {old_port} to {new_port}."
            )),
            None => logger::write_warning(format!(
                "Starting replacement proxy listener on port {new_port}."
            )),
        }

        // Start the new proxy server runtime with the requested port
        // and wait for readiness until the timeout.
        let (candidate, ready) = self
            .start_proxy_runtime(new_port, Some(STARTING_TIMEOUT))
            .await;
        if !ready {
            // If the new proxy server runtime is not ready, mark the last selected local port.
            self.last_selected_local_port = Some(new_port);

            // Stop the candidate proxy runtime since it failed to start properly.
            self.stop_proxy_runtime(candidate).await;

            // Stop the redirector if it is running, since the desired listener startup failed.
            if self.stop_redirector(
                format!("RuntimeCoordinator stopped Redirector after listener startup failed on port {new_port}."),
            ).await {
                self.stop_proxy_server(
                    "RuntimeCoordinator stopped previous listener after failed handoff.".to_string(),
                ).await;
            }
            return false;
        }

        // Update a RUNNING redirector in place; otherwise stop any previous-port
        // startup before retiring its listener. The caller starts the new redirector.
        if redirector_ready_for_policy_update {
            if let Err(e) = self
                .shared_state
                .get_redirector_shared_state()
                .set_local_port(new_port)
                .await
            {
                logger::write_error(format!(
                    "Failed to stage redirect policies for proxy port {new_port}: {e}"
                ));
                self.stop_proxy_runtime(candidate).await;
                return false;
            }

            provision::update_redirector_policy(
                self.shared_state.get_redirector_shared_state(),
                self.shared_state.get_access_control_shared_state(),
            )
            .await;
        } else {
            // If the redirector is not ready for a policy update, attempt to stop it before shutting down the old listener.
            if !self
                .stop_redirector(
                    "RuntimeCoordinator stopped previous Redirector before listener handoff."
                        .to_string(),
                )
                .await
            {
                // Failed to stop the redirector, so we cannot safely proceed with the listener handoff.
                // as the redirector could still be running, while after we shut down the older listener,
                // there could be a race/small time window where it still redirecting traffic to the old listener.
                // Therefore, we must abort the listener-handoff to prevent any traffic disruption.

                logger::write_error(
                    "Aborting proxy listener handoff due to failure to stop the starting redirector.".to_string(),
                );
                self.stop_proxy_runtime(candidate).await;
                return false;
            }
        }

        // At this point, the redirector is either ready for a policy update or has been successfully stopped.
        // We can safely proceed with committing the new listener and stopping the old one.

        candidate.listener_committed.cancel();
        self.last_selected_local_port = Some(new_port);
        if let Some(old_runtime) = self.proxy_server_runtime.replace(candidate) {
            // Stop the old proxy runtime.
            let old_port = old_runtime.local_port;
            self.stop_proxy_runtime(old_runtime).await;
            logger::write_information(format!(
                "Completed proxy listener handoff from port {old_port} to {new_port}."
            ));
        } else {
            logger::write_information(format!(
                "Started replacement proxy listener on port {new_port}."
            ));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{
        evaluate_status, set_fallback_reason_for_soft_audit, should_reconcile_proxy_port,
        starting_timed_out, PairAction, RuntimeCoordinator, STARTING_TIMEOUT,
    };
    use crate::common::logger;
    use crate::proxy_agent_status::ProxyAgentStatusTask;
    use crate::shared_state::agent_status_wrapper::{AgentStatusModule, RuntimeStatusSnapshot};
    use crate::shared_state::SharedState;
    use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::time::Instant;

    fn coordinator() -> RuntimeCoordinator {
        RuntimeCoordinator {
            shared_state: SharedState::start_all(),
            last_selected_local_port: None,
            proxy_server_runtime: None,
            redirector_runtime: None,
            proxy_starting_since: None,
            redirector_starting_since: None,
        }
    }

    async fn set_desired_port(coordinator: &RuntimeCoordinator, port: u16) {
        coordinator
            .shared_state
            .get_agent_status_shared_state()
            .set_desired_local_port(port)
            .await
            .unwrap();
    }

    async fn wait_for_proxy_state(coordinator: &RuntimeCoordinator, expected: ModuleState) {
        let mut status = coordinator
            .shared_state
            .get_agent_status_shared_state()
            .subscribe_runtime_status();
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                if status.borrow_and_update().proxy_server_state == expected {
                    break;
                }
                status.changed().await.unwrap();
            }
        })
        .await
        .unwrap();
    }

    fn runtime_status(coordinator: &RuntimeCoordinator) -> RuntimeStatusSnapshot {
        coordinator
            .shared_state
            .get_agent_status_shared_state()
            .subscribe_runtime_status()
            .borrow()
            .clone()
    }

    async fn serialized_proxy_status(coordinator: &RuntimeCoordinator) -> serde_json::Value {
        let aggregate = ProxyAgentStatusTask::get_proxy_agent_aggregate_status(
            &coordinator.shared_state.get_agent_status_shared_state(),
            &coordinator.shared_state.get_key_keeper_shared_state(),
            &coordinator
                .shared_state
                .get_connection_summary_shared_state(),
        )
        .await;
        serde_json::to_value(aggregate.proxyAgentStatus).unwrap()
    }

    #[tokio::test]
    async fn healthy_soft_audit_then_failed_port_change_reports_original_fallback() {
        let mut coordinator = coordinator();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        set_desired_port(&coordinator, 0).await;
        coordinator.start_proxy_server(0).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        // Simulate a healthy redirector without loading real eBPF programs.
        agent_status
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let healthy = runtime_status(&coordinator);
        assert_eq!(PairAction::None, evaluate_status(&healthy, false));
        let previous_soft_audit_enabled = healthy.soft_audit_enabled;
        assert!(serialized_proxy_status(&coordinator).await["auditFallback"].is_null());

        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        set_desired_port(&coordinator, port).await;
        assert!(!coordinator.handoff_proxy_server(port, true).await);
        let failed = runtime_status(&coordinator);
        assert!(failed.both_at_ultimate_state());
        assert_eq!(ModuleState::STOPPED, failed.proxy_server_state);
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(&failed, previous_soft_audit_enabled),
        );
        let original_error = agent_status
            .get_module_status(AgentStatusModule::ProxyServer)
            .await
            .message;
        assert!(original_error.contains("Failed to bind"));
        coordinator.stop_pair(&failed).await;

        let reported = serialized_proxy_status(&coordinator).await;
        assert_eq!(
            serde_json::json!({
                "fallbacked": true,
                "reason": format!(
                    "{}\r\n{original_error}\r\n",
                    reported["ebpfProgramStatus"]["message"].as_str().unwrap(),
                ),
            }),
            reported["auditFallback"],
        );
        assert_eq!("STOPPED", reported["ebpfProgramStatus"]["status"]);
        assert!(reported["ebpfProgramStatus"]["message"]
            .as_str()
            .unwrap()
            .contains("RuntimeCoordinator stopped Redirector"));
        for _ in 0..3 {
            coordinator.stop_pair(&runtime_status(&coordinator)).await;
            assert_eq!(
                serde_json::json!({
                    "fallbacked": true,
                    "reason": format!(
                        "{}\r\n{original_error}\r\n",
                        reported["ebpfProgramStatus"]["message"].as_str().unwrap(),
                    ),
                }),
                serialized_proxy_status(&coordinator).await["auditFallback"],
            );
        }

        agent_status.set_soft_audit_mode(false).await.unwrap();
        assert!(serialized_proxy_status(&coordinator).await["auditFallback"].is_null());
        agent_status
            .set_module_status_message(
                "A new redirector failure".to_string(),
                AgentStatusModule::Redirector,
            )
            .await
            .unwrap();
        agent_status
            .set_module_status_message(
                "A new listener failure".to_string(),
                AgentStatusModule::ProxyListener(port),
            )
            .await
            .unwrap();
        set_fallback_reason_for_soft_audit(&agent_status).await;
        assert!(serialized_proxy_status(&coordinator).await["auditFallback"].is_null());
        agent_status.set_soft_audit_mode(true).await.unwrap();
        coordinator.stop_pair(&runtime_status(&coordinator)).await;
        let renewed = serialized_proxy_status(&coordinator).await;
        assert_eq!(
            serde_json::json!({
                "fallbacked": true,
                "reason": "A new redirector failure\r\nA new listener failure\r\n",
            }),
            renewed["auditFallback"],
        );
        assert_ne!(reported["auditFallback"], renewed["auditFallback"]);

        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let recovered_port = reserved.local_addr().unwrap().port();
        drop(reserved);
        set_desired_port(&coordinator, recovered_port).await;
        assert!(coordinator.handoff_proxy_server(recovered_port, true).await);
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        agent_status
            .set_module_state(ModuleState::STARTING, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let partially_recovered = serialized_proxy_status(&coordinator).await;
        agent_status
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let recovered = serialized_proxy_status(&coordinator).await;
        agent_status
            .set_module_status_message(
                "Later redirector failure".to_string(),
                AgentStatusModule::Redirector,
            )
            .await
            .unwrap();
        agent_status
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
            .await
            .unwrap();
        coordinator.stop_pair(&runtime_status(&coordinator)).await;
        let failed_again = serialized_proxy_status(&coordinator).await;
        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        coordinator.shared_state.get_cancellation_token().cancel();

        assert_eq!(
            renewed["auditFallback"],
            partially_recovered["auditFallback"]
        );
        assert_eq!("RUNNING", recovered["ebpfProgramStatus"]["status"]);
        assert_eq!("RUNNING", recovered["proxyListenerStatus"]["status"]);
        assert!(recovered["auditFallback"].is_null());
        assert!(agent_status.get_soft_audit_mode().await.unwrap());
        assert_eq!(
            serde_json::json!({
                "fallbacked": true,
                "reason": "Later redirector failure\r\n",
            }),
            failed_again["auditFallback"],
        );
    }

    #[tokio::test]
    async fn non_ascii_fallback_capture_completes_healthy_partner_shutdown() {
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let mut coordinator = coordinator();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        set_desired_port(&coordinator, port).await;
        coordinator.start_proxy_server(port).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        agent_status
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let healthy = runtime_status(&coordinator);
        assert!(healthy.both_running());
        assert_eq!(PairAction::None, evaluate_status(&healthy, false));
        let listener_token = coordinator
            .proxy_server_runtime
            .as_ref()
            .unwrap()
            .cancellation_token
            .clone();

        agent_status
            .set_module_status_message(
                format!("{}\u{e9}", "a".repeat(1023)),
                AgentStatusModule::Redirector,
            )
            .await
            .unwrap();
        agent_status
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let failed = runtime_status(&coordinator);
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(&failed, healthy.soft_audit_enabled),
        );

        // Retain ownership outside the task so even a capture panic permits test cleanup.
        let coordinator = std::sync::Arc::new(tokio::sync::Mutex::new(coordinator));
        let stopping_coordinator = coordinator.clone();
        let mut stopping = tokio::spawn(async move {
            stopping_coordinator.lock().await.stop_pair(&failed).await;
        });
        let result = tokio::time::timeout(Duration::from_secs(2), &mut stopping).await;
        if result.is_err() {
            stopping.abort();
            let _ = stopping.await;
        }
        let mut coordinator = coordinator.lock().await;
        if !matches!(&result, Ok(Ok(()))) {
            coordinator
                .stop_proxy_server("Test cleanup after capture failure.".to_string())
                .await;
            coordinator.shared_state.get_cancellation_token().cancel();
        }
        result.unwrap().unwrap();

        assert!(listener_token.is_cancelled());
        assert!(coordinator.proxy_server_runtime.is_none());
        assert_eq!(Some(port), coordinator.last_selected_local_port);
        assert_eq!(
            ModuleState::STOPPED,
            runtime_status(&coordinator).proxy_server_state
        );
        assert_eq!(
            Some(format!("{}...\r\n", "a".repeat(1023))),
            agent_status.get_fallback_reason().await.unwrap(),
        );
        let _reused_port = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        assert_eq!(
            serde_json::json!({
                "fallbacked": true,
                "reason": format!("{}...\r\n", "a".repeat(1023)),
            }),
            serialized_proxy_status(&coordinator).await["auditFallback"],
        );
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn repeated_oversized_fallback_capture_does_not_log_or_skip_refresh() {
        const CHILD_LOG_DIR: &str = "GPA_FALLBACK_CAPTURE_TEST_LOG_DIR";
        const TEST_NAME: &str =
            "runtime_coordinator::tests::repeated_oversized_fallback_capture_does_not_log_or_skip_refresh";
        let log_dir = match std::env::var_os(CHILD_LOG_DIR) {
            Some(path) => std::path::PathBuf::from(path),
            None => {
                // Isolate the process-global logger from other tests.
                let log_dir = std::env::temp_dir()
                    .join(format!("gpa-fallback-capture-{}", uuid::Uuid::new_v4()));
                std::fs::create_dir(&log_dir).unwrap();
                let output_path = log_dir.join("child-output.log");
                let output_file = std::fs::File::create(&output_path).unwrap();
                let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", TEST_NAME, "--nocapture"])
                    .env(CHILD_LOG_DIR, &log_dir)
                    .stdout(output_file.try_clone().unwrap())
                    .stderr(output_file)
                    .spawn()
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(30);
                let mut timed_out = false;
                let exit_status = loop {
                    if let Some(status) = child.try_wait().unwrap() {
                        break status;
                    }
                    if Instant::now() >= deadline {
                        timed_out = true;
                        child.kill().unwrap();
                        break child.wait().unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                };
                let output = std::fs::read_to_string(&output_path).unwrap();
                let completed = log_dir.join("completed").exists();
                for name in ["capture.log", "child-output.log", "completed"] {
                    let path = log_dir.join(name);
                    if path.exists() {
                        std::fs::remove_file(path).unwrap();
                    }
                }
                std::fs::remove_dir(log_dir).unwrap();
                assert!(!timed_out, "Fallback capture test timed out:\n{output}");
                assert!(
                    exit_status.success(),
                    "Fallback capture child failed:\n{output}"
                );
                assert!(
                    completed,
                    "Fallback capture child did not complete:\n{output}"
                );
                return;
            }
        };
        proxy_agent_shared::logger::init_loggers(
            log_dir.clone(),
            &[(logger::AGENT_LOGGER_KEY, "capture.log")],
            logger::AGENT_LOGGER_KEY,
            1024 * 1024,
            1,
            proxy_agent_shared::logger::LoggerLevel::Info,
        );
        let coordinator = coordinator();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        set_desired_port(&coordinator, 0).await;
        for module in [
            AgentStatusModule::Redirector,
            AgentStatusModule::ProxyListener(0),
        ] {
            agent_status
                .set_module_state(ModuleState::STOPPED, module)
                .await
                .unwrap();
        }
        let listener_message = "l".repeat(1025);
        assert!(agent_status
            .set_module_status_message(
                listener_message.clone(),
                AgentStatusModule::ProxyListener(0),
            )
            .await
            .unwrap());
        let log_path = log_dir.join("capture.log");
        for (message, prefix) in [
            (
                format!("{}\u{e9} initial suffix", "a".repeat(1023)),
                "a".repeat(1023),
            ),
            (
                format!("{}\u{e9} changed suffix", "a".repeat(1023)),
                "a".repeat(1023),
            ),
            (format!("{}\u{1f600}", "b".repeat(1023)), "b".repeat(1023)),
        ] {
            assert!(agent_status
                .set_module_status_message(message.clone(), AgentStatusModule::Redirector)
                .await
                .unwrap());
            let before = std::fs::read_to_string(&log_path).unwrap();
            assert_eq!(1, before.matches(&message).count());
            assert_eq!(1, before.matches(&listener_message).count());
            let expected_reason = format!("{prefix}...\r\n{}...\r\n", "l".repeat(1024));
            for _ in 0..3 {
                agent_status
                    .set_fallback_reason(Some("Stale reason sentinel".to_string()))
                    .await
                    .unwrap();
                set_fallback_reason_for_soft_audit(&agent_status).await;
                assert_eq!(
                    Some(expected_reason.clone()),
                    agent_status.get_fallback_reason().await.unwrap(),
                );
                assert_eq!(
                    serde_json::json!({
                        "fallbacked": true,
                        "reason": expected_reason,
                    }),
                    serialized_proxy_status(&coordinator).await["auditFallback"],
                );
                assert_eq!(
                    message,
                    agent_status
                        .get_module_status_message(AgentStatusModule::Redirector)
                        .await
                        .unwrap(),
                );
                assert!(!agent_status
                    .set_module_status_message(message.clone(), AgentStatusModule::Redirector)
                    .await
                    .unwrap());
            }
            let after = std::fs::read_to_string(&log_path).unwrap();
            assert_eq!(
                before.len(),
                after.len(),
                "Recurring capture added log bytes"
            );
            assert_eq!(before, after);
        }
        for module in [
            AgentStatusModule::Redirector,
            AgentStatusModule::ProxyServer,
        ] {
            agent_status
                .set_module_state(ModuleState::RUNNING, module)
                .await
                .unwrap();
        }
        assert!(agent_status.get_fallback_reason().await.unwrap().is_none());
        let recovered_log = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            1,
            recovered_log
                .matches("is healthy; reset fallback reason.")
                .count()
        );
        for _ in 0..3 {
            set_fallback_reason_for_soft_audit(&agent_status).await;
            assert!(serialized_proxy_status(&coordinator).await["auditFallback"].is_null());
        }
        assert_eq!(recovered_log, std::fs::read_to_string(&log_path).unwrap());
        coordinator.shared_state.get_cancellation_token().cancel();
        std::fs::write(log_dir.join("completed"), "ok").unwrap();
    }

    #[tokio::test]
    async fn soft_audit_overwrites_fallback_reason_on_every_reconciliation() {
        let mut coordinator = coordinator();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        set_desired_port(&coordinator, 0).await;
        for (module, message) in [
            (AgentStatusModule::Redirector, "Initial redirector failure"),
            (
                AgentStatusModule::ProxyListener(0),
                "Initial listener failure",
            ),
        ] {
            agent_status
                .set_module_state(ModuleState::STOPPED, module.clone())
                .await
                .unwrap();
            agent_status
                .set_module_status_message(message.to_string(), module)
                .await
                .unwrap();
        }
        coordinator.stop_pair(&runtime_status(&coordinator)).await;
        assert_eq!(
            serde_json::json!({
                "fallbacked": true,
                "reason": "Initial redirector failure\r\nInitial listener failure\r\n",
            }),
            serialized_proxy_status(&coordinator).await["auditFallback"],
        );
        agent_status
            .set_module_status_message(
                "Updated redirector failure".to_string(),
                AgentStatusModule::Redirector,
            )
            .await
            .unwrap();
        agent_status
            .set_module_status_message(
                "Updated listener failure".to_string(),
                AgentStatusModule::ProxyListener(0),
            )
            .await
            .unwrap();
        for _ in 0..3 {
            assert!(runtime_status(&coordinator).soft_audit_enabled);
            coordinator.stop_pair(&runtime_status(&coordinator)).await;
            assert_eq!(
                serde_json::json!({
                    "fallbacked": true,
                    "reason": "Updated redirector failure\r\nUpdated listener failure\r\n",
                }),
                serialized_proxy_status(&coordinator).await["auditFallback"],
            );
        }
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn healthy_soft_audit_does_not_create_or_retain_a_fallback_reason() {
        let coordinator = coordinator();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        for module in [
            AgentStatusModule::Redirector,
            AgentStatusModule::ProxyServer,
        ] {
            agent_status
                .set_module_state(ModuleState::RUNNING, module)
                .await
                .unwrap();
        }
        set_fallback_reason_for_soft_audit(&agent_status).await;
        assert!(serialized_proxy_status(&coordinator).await["auditFallback"].is_null());
        agent_status
            .set_fallback_reason(Some("Existing fallback".to_string()))
            .await
            .unwrap();
        set_fallback_reason_for_soft_audit(&agent_status).await;
        assert!(serialized_proxy_status(&coordinator).await["auditFallback"].is_null());
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn soft_audit_stop_does_not_reconcile_the_selected_port_again() {
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, 0).await;
        coordinator.start_proxy_server(0).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        let listener_token = coordinator
            .proxy_server_runtime
            .as_ref()
            .unwrap()
            .cancellation_token
            .clone();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        agent_status
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let status = runtime_status(&coordinator);
        assert!(status.both_at_ultimate_state());
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(&status, false),
        );
        coordinator.stop_pair(&status).await;
        wait_for_proxy_state(&coordinator, ModuleState::STOPPED).await;
        assert!(listener_token.is_cancelled());

        for _ in 0..3 {
            let status = runtime_status(&coordinator);
            assert_eq!(Some(0), coordinator.last_selected_local_port);
            assert!(!should_reconcile_proxy_port(
                &status,
                coordinator.last_selected_local_port,
            ));
            assert_eq!(
                PairAction::StopPairForSoftAudit,
                evaluate_status(&status, true),
            );
            coordinator.stop_pair(&status).await;
            assert!(coordinator.proxy_server_runtime.is_none());
            assert!(coordinator.redirector_runtime.is_none());
        }
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn changed_port_is_selected_once_after_soft_audit_stop() {
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, 0).await;
        coordinator.start_proxy_server(0).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        agent_status
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
            .await
            .unwrap();
        coordinator.stop_pair(&runtime_status(&coordinator)).await;

        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let new_port = reserved.local_addr().unwrap().port();
        drop(reserved);
        set_desired_port(&coordinator, new_port).await;
        assert!(should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));
        assert!(coordinator.handoff_proxy_server(new_port, false).await);
        assert_eq!(Some(new_port), coordinator.last_selected_local_port);
        let selected = coordinator.proxy_server_runtime.as_ref().unwrap();
        assert_eq!(new_port, selected.local_port);
        assert!(selected.listener_committed.is_cancelled());
        let listener_token = selected.cancellation_token.clone();
        assert!(!should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));

        coordinator.stop_pair(&runtime_status(&coordinator)).await;
        assert!(listener_token.is_cancelled());
        assert!(coordinator.proxy_server_runtime.is_none());
        assert!(!should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));
        set_desired_port(&coordinator, crate::common::constants::PROXY_AGENT_PORT).await;
        assert!(should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn disabling_soft_audit_restarts_listener_at_the_selected_port_once() {
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, port).await;
        coordinator.start_proxy_server(port).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status.set_soft_audit_mode(true).await.unwrap();
        agent_status
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::Redirector)
            .await
            .unwrap();
        coordinator.stop_pair(&runtime_status(&coordinator)).await;
        assert_eq!(Some(port), coordinator.last_selected_local_port);

        agent_status.set_soft_audit_mode(false).await.unwrap();
        // Simulate redirector recovery so start_pair cannot load real eBPF programs.
        agent_status
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let status = runtime_status(&coordinator);
        assert!(!should_reconcile_proxy_port(
            &status,
            coordinator.last_selected_local_port,
        ));
        assert_eq!(PairAction::StartPair, evaluate_status(&status, true));
        coordinator.start_pair(&status).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        let selected = coordinator.proxy_server_runtime.as_ref().unwrap();
        assert_eq!(port, selected.local_port);
        assert_eq!(Some(port), coordinator.last_selected_local_port);
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok());
        assert_eq!(
            PairAction::None,
            evaluate_status(&runtime_status(&coordinator), false),
        );
        assert!(coordinator.redirector_runtime.is_none());
        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn handoff_records_selected_port_when_desired_port_changes_again() {
        let mut coordinator = coordinator();
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let latest_port = reserved.local_addr().unwrap().port();
        set_desired_port(&coordinator, 0).await;
        let earlier_status = runtime_status(&coordinator);
        assert!(should_reconcile_proxy_port(
            &earlier_status,
            coordinator.last_selected_local_port,
        ));

        set_desired_port(&coordinator, latest_port).await;
        assert!(
            coordinator
                .handoff_proxy_server(earlier_status.desired_local_port, false)
                .await
        );
        assert_eq!(Some(0), coordinator.last_selected_local_port);
        assert_eq!(
            0,
            coordinator
                .proxy_server_runtime
                .as_ref()
                .unwrap()
                .local_port,
        );
        assert!(should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));

        drop(reserved);
        assert!(coordinator.handoff_proxy_server(latest_port, false).await);
        assert_eq!(Some(latest_port), coordinator.last_selected_local_port);
        assert!(!should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));
        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        coordinator.shared_state.get_cancellation_token().cancel();
    }

    #[tokio::test]
    async fn same_port_reselection_records_selection_for_every_listener_state() {
        let retained_port = 3080;
        let failed_port = 4000;
        for state in [
            ModuleState::RUNNING,
            ModuleState::STARTING,
            ModuleState::STOPPED,
        ] {
            let mut coordinator = coordinator();
            set_desired_port(&coordinator, retained_port).await;
            coordinator.proxy_server_runtime = Some(super::ProxyServerRuntime {
                local_port: retained_port,
                cancellation_token: tokio_util::sync::CancellationToken::new(),
                listener_committed: tokio_util::sync::CancellationToken::new(),
                thread: None,
            });
            coordinator.last_selected_local_port = Some(failed_port);
            coordinator
                .shared_state
                .get_agent_status_shared_state()
                .set_module_state(
                    state.clone(),
                    AgentStatusModule::ProxyListener(retained_port),
                )
                .await
                .unwrap();
            let before = runtime_status(&coordinator);
            assert_eq!(retained_port, before.desired_local_port);
            assert_eq!(state, before.proxy_server_state);
            assert!(should_reconcile_proxy_port(
                &before,
                coordinator.last_selected_local_port,
            ));

            let ready = coordinator.handoff_proxy_server(retained_port, false).await;

            assert_eq!(state == ModuleState::RUNNING, ready, "State: {state:?}");
            assert_eq!(
                Some(retained_port),
                coordinator.last_selected_local_port,
                "State: {state:?}",
            );
            assert!(
                !should_reconcile_proxy_port(
                    &runtime_status(&coordinator),
                    coordinator.last_selected_local_port,
                ),
                "State: {state:?}",
            );
            coordinator.shared_state.get_cancellation_token().cancel();
        }
    }

    fn poisoned_bpf_object() -> std::sync::Arc<std::sync::Mutex<crate::redirector::BpfObject>> {
        let bpf_object = std::sync::Arc::new(std::sync::Mutex::new(
            crate::redirector::BpfObject::default(),
        ));
        let poisoning_object = bpf_object.clone();
        assert!(std::thread::spawn(move || {
            let _guard = poisoning_object.lock().unwrap();
            panic!("Injected BPF object lock poisoning for close-error test.");
        })
        .join()
        .is_err());
        assert!(bpf_object.is_poisoned());
        bpf_object
    }

    async fn assert_handoff_close_error_retains_old_listener(
        candidate_ready: bool,
        cleanup_during_start: bool,
    ) {
        let reserved_old = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_port = reserved_old.local_addr().unwrap().port();
        let reserved_candidate = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let candidate_port = reserved_candidate.local_addr().unwrap().port();
        let mut coordinator = coordinator();
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        let redirector_state = coordinator.shared_state.get_redirector_shared_state();
        let provision_state = coordinator.shared_state.get_provision_shared_state();
        let redirector_status = if candidate_ready {
            ModuleState::STARTING
        } else {
            ModuleState::RUNNING
        };
        set_desired_port(&coordinator, candidate_port).await;
        redirector_state.set_local_port(old_port).await.unwrap();
        agent_status
            .set_module_state(redirector_status.clone(), AgentStatusModule::Redirector)
            .await
            .unwrap();
        redirector_state
            .update_bpf_object(poisoned_bpf_object())
            .await
            .unwrap();
        if cleanup_during_start {
            let cancellation = tokio_util::sync::CancellationToken::new();
            let stopping = cancellation.clone();
            let startup_redirector_state = redirector_state.clone();
            let startup_agent_status = agent_status.clone();
            coordinator.redirector_runtime = Some(super::RedirectorRuntime {
                cancellation_token: cancellation,
                start_task: tokio::spawn(async move {
                    stopping.cancelled().await;
                    crate::redirector::close(startup_redirector_state, startup_agent_status).await
                }),
            });
        }

        drop(reserved_old);
        let (old_runtime, old_ready) = coordinator
            .start_proxy_runtime(old_port, Some(Duration::from_secs(8)))
            .await;
        let old_token = old_runtime.cancellation_token.clone();
        // Keep the old listener uncommitted to isolate candidate provisioning.
        coordinator.proxy_server_runtime = Some(old_runtime);
        coordinator.last_selected_local_port = Some(old_port);
        if !old_ready {
            coordinator
                .stop_proxy_server("Test cleanup after old listener startup failure.".to_string())
                .await;
            coordinator.shared_state.get_cancellation_token().cancel();
        }
        assert!(old_ready);
        let occupied_candidate = if candidate_ready {
            drop(reserved_candidate);
            None
        } else {
            Some(reserved_candidate)
        };

        let handed_off = coordinator
            .handoff_proxy_server(candidate_port, !candidate_ready)
            .await;
        let retained_runtime = coordinator.proxy_server_runtime.as_ref().map(|runtime| {
            (
                runtime.local_port,
                runtime.thread.is_some(),
                runtime.cancellation_token.is_cancelled(),
            )
        });
        let old_cancelled = old_token.is_cancelled();
        let old_status = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(old_port))
            .await;
        let candidate_status = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(candidate_port))
            .await;
        let close_status = agent_status
            .get_module_status(AgentStatusModule::Redirector)
            .await;
        let selected_port = coordinator.last_selected_local_port;
        let redirector_port = redirector_state.get_local_port().await;
        let provision_flags = provision_state.get_state().await;
        let bpf_slot_empty = redirector_state
            .get_bpf_object()
            .await
            .map(|object| object.is_none());
        let startup_joined = coordinator.redirector_runtime.is_none();
        let old_bind_error = TcpListener::bind(("127.0.0.1", old_port))
            .await
            .err()
            .map(|error| error.kind());
        drop(occupied_candidate);
        let candidate_rebound = TcpListener::bind(("127.0.0.1", candidate_port)).await;

        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        coordinator.shared_state.get_cancellation_token().cancel();

        assert!(!handed_off);
        assert_eq!(Some((old_port, true, false)), retained_runtime);
        assert!(!old_cancelled);
        assert_eq!(ModuleState::RUNNING, old_status.status);
        assert_eq!(Some(std::io::ErrorKind::AddrInUse), old_bind_error);
        assert_eq!(ModuleState::STOPPED, candidate_status.status);
        assert!(
            candidate_rebound.is_ok(),
            "Candidate port was not released: {candidate_rebound:?}",
        );
        assert_eq!(old_port, redirector_port.unwrap());
        assert_eq!(
            if cleanup_during_start {
                ModuleState::STOPPED
            } else {
                redirector_status
            },
            close_status.status,
        );
        if cleanup_during_start {
            assert!(close_status
                .message
                .contains("Redirector startup cancellation cleanup failed"));
        } else {
            assert!(close_status.message.contains("Failed to stop Redirector"));
        }
        assert!(close_status.message.contains("BPF object lock is poisoned"));
        assert!(bpf_slot_empty.unwrap());
        assert!(startup_joined);
        assert!(!provision_flags
            .unwrap()
            .contains(crate::provision::ProvisionFlags::LISTENER_READY));
        assert_eq!(
            Some(if candidate_ready {
                old_port
            } else {
                candidate_port
            }),
            selected_port,
        );
        if candidate_ready {
            assert!(candidate_status.message.contains("Started proxy listener"));
        } else {
            assert!(candidate_status.message.contains("Failed to bind"));
        }
    }

    #[tokio::test]
    async fn failed_listener_handoff_retains_old_listener_on_close_error() {
        assert_handoff_close_error_retains_old_listener(false, false).await;
    }

    #[tokio::test]
    async fn ready_listener_handoff_retains_old_listener_on_close_error() {
        assert_handoff_close_error_retains_old_listener(true, false).await;
    }

    #[tokio::test]
    async fn failed_listener_handoff_retains_old_listener_after_startup_cleanup_error() {
        assert_handoff_close_error_retains_old_listener(false, true).await;
    }

    #[tokio::test]
    async fn ready_listener_handoff_retains_old_listener_after_startup_cleanup_error() {
        assert_handoff_close_error_retains_old_listener(true, true).await;
    }

    #[tokio::test]
    async fn stop_redirector_preserves_task_and_close_errors() {
        for task_panics in [false, true] {
            let mut coordinator = coordinator();
            let redirector_state = coordinator.shared_state.get_redirector_shared_state();
            redirector_state
                .update_bpf_object(poisoned_bpf_object())
                .await
                .unwrap();
            let cancellation = tokio_util::sync::CancellationToken::new();
            let stopping = cancellation.clone();
            coordinator.redirector_runtime = Some(super::RedirectorRuntime {
                cancellation_token: cancellation,
                start_task: tokio::spawn(async move {
                    stopping.cancelled().await;
                    assert!(!task_panics, "Injected redirector task panic.");
                    Err(crate::common::error::Error::Bpf(
                        crate::common::error::BpfErrorType::CloseBpfObject(
                            "Injected first cleanup failure".to_string(),
                        ),
                    ))
                }),
            });

            let stopped = coordinator
                .stop_redirector("Test shutdown".to_string())
                .await;
            let status = coordinator
                .shared_state
                .get_agent_status_shared_state()
                .get_module_status(AgentStatusModule::Redirector)
                .await;
            let slot_empty = redirector_state
                .get_bpf_object()
                .await
                .map(|object| object.is_none());
            coordinator.shared_state.get_cancellation_token().cancel();

            assert!(!stopped);
            assert!(coordinator.redirector_runtime.is_none());
            assert!(slot_empty.unwrap(), "Explicit close was not attempted");
            assert!(status.message.contains("BPF object lock is poisoned"));
            if task_panics {
                assert!(status.message.contains("start task failed while stopping"));
            } else {
                assert!(status.message.contains("Injected first cleanup failure"));
            }
        }
    }

    #[tokio::test]
    async fn handoff_cancels_bind_retries_without_overwriting_desired_listener() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_port = occupied.local_addr().unwrap().port();
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, old_port).await;
        coordinator.start_proxy_server(old_port).await;
        let old_token = coordinator
            .proxy_server_runtime
            .as_ref()
            .unwrap()
            .cancellation_token
            .clone();
        let cancellation = tokio_util::sync::CancellationToken::new();
        let stopping = cancellation.clone();
        let (order_tx, order_rx) = tokio::sync::oneshot::channel();
        coordinator.redirector_runtime = Some(super::RedirectorRuntime {
            cancellation_token: cancellation,
            start_task: tokio::spawn(async move {
                stopping.cancelled().await;
                order_tx.send(!old_token.is_cancelled()).unwrap();
                Ok(())
            }),
        });

        set_desired_port(&coordinator, 0).await;
        assert!(tokio::time::timeout(
            Duration::from_secs(2),
            coordinator.handoff_proxy_server(0, false),
        )
        .await
        .unwrap());
        assert!(
            order_rx.await.unwrap(),
            "Old listener stopped before redirector task completed"
        );
        assert!(coordinator.redirector_runtime.is_none());
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        let aggregate = agent_status
            .get_module_status(AgentStatusModule::ProxyServer)
            .await;
        assert_eq!(ModuleState::RUNNING, aggregate.status);
        let retired = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(old_port))
            .await;
        assert_eq!(ModuleState::UNKNOWN, retired.status);
        assert_eq!(
            PairAction::None,
            evaluate_status(&status(true, aggregate.status, ModuleState::RUNNING), false),
        );

        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        wait_for_proxy_state(&coordinator, ModuleState::STOPPED).await;
    }

    #[tokio::test]
    async fn policy_update_failure_keeps_new_runtime_and_allows_old_port_reuse() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old_port = occupied.local_addr().unwrap().port();
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, old_port).await;
        coordinator.start_proxy_server(old_port).await;
        wait_for_proxy_state(&coordinator, ModuleState::STOPPED).await;
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        let failed = agent_status
            .get_module_status(AgentStatusModule::ProxyServer)
            .await;
        assert!(failed.message.contains("Failed to bind"));
        assert_eq!(Some(old_port), coordinator.last_selected_local_port);
        let mut updates = agent_status.subscribe_runtime_status();
        updates.borrow_and_update();
        let redirector_state = coordinator.shared_state.get_redirector_shared_state();
        redirector_state.set_local_port(old_port).await.unwrap();

        // Missing BPF policies must not reject the selected runtime or restore the old port.
        set_desired_port(&coordinator, 0).await;
        assert!(coordinator.handoff_proxy_server(0, true).await);
        assert_eq!(Some(0), coordinator.last_selected_local_port);
        assert!(updates.has_changed().unwrap());
        let after = agent_status
            .get_module_status(AgentStatusModule::ProxyServer)
            .await;
        assert_eq!(ModuleState::RUNNING, after.status);
        let retired = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(old_port))
            .await;
        assert_eq!(ModuleState::UNKNOWN, retired.status);
        assert_eq!(
            ModuleState::RUNNING,
            agent_status
                .get_module_status(AgentStatusModule::ProxyListener(0))
                .await
                .status,
        );
        let selected = coordinator.proxy_server_runtime.as_ref().unwrap();
        assert_eq!(0, selected.local_port);
        assert!(!selected.cancellation_token.is_cancelled());
        assert!(selected.listener_committed.is_cancelled());
        assert_eq!(0, redirector_state.get_local_port().await.unwrap());

        drop(occupied);
        set_desired_port(&coordinator, old_port).await;
        coordinator.start_proxy_server(old_port).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        let restarted = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(old_port))
            .await;
        assert_eq!(ModuleState::RUNNING, restarted.status);
        assert!(!restarted.message.contains("Failed to bind"));
        assert!(tokio::net::TcpStream::connect(("127.0.0.1", old_port))
            .await
            .is_ok());
        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
    }

    #[tokio::test]
    async fn failed_handoff_stops_redirector_before_old_listener() {
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, port).await;
        coordinator.start_proxy_server(port).await;
        wait_for_proxy_state(&coordinator, ModuleState::RUNNING).await;
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        let mut updates = agent_status.subscribe_runtime_status();
        updates.borrow_and_update();
        let redirector_state = coordinator.shared_state.get_redirector_shared_state();
        redirector_state.set_local_port(port).await.unwrap();
        agent_status
            .set_module_state(ModuleState::RUNNING, AgentStatusModule::Redirector)
            .await
            .unwrap();
        let old_listener_token = coordinator
            .proxy_server_runtime
            .as_ref()
            .unwrap()
            .cancellation_token
            .clone();
        let cancellation = tokio_util::sync::CancellationToken::new();
        let stopping = cancellation.clone();
        let old_token = old_listener_token.clone();
        let (order_tx, order_rx) = tokio::sync::oneshot::channel();
        coordinator.redirector_runtime = Some(super::RedirectorRuntime {
            cancellation_token: cancellation,
            start_task: tokio::spawn(async move {
                stopping.cancelled().await;
                order_tx.send(!old_token.is_cancelled()).unwrap();
                Ok(())
            }),
        });

        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let candidate_port = occupied.local_addr().unwrap().port();
        set_desired_port(&coordinator, candidate_port).await;
        assert!(!coordinator.handoff_proxy_server(candidate_port, true).await);
        assert!(
            order_rx.await.unwrap(),
            "Old listener stopped before redirector task completed"
        );
        assert_eq!(Some(candidate_port), coordinator.last_selected_local_port);
        let failed = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(candidate_port))
            .await;
        assert_eq!(ModuleState::STOPPED, failed.status);
        assert!(failed.message.contains("Failed to bind"));
        assert!(coordinator.proxy_server_runtime.is_none());
        assert!(coordinator.redirector_runtime.is_none());
        assert!(old_listener_token.is_cancelled());
        assert_eq!(
            ModuleState::STOPPED,
            runtime_status(&coordinator).redirector_state
        );
        assert_eq!(port, redirector_state.get_local_port().await.unwrap());
        assert!(updates.has_changed().unwrap());
        assert_eq!(ModuleState::STOPPED, updates.borrow().proxy_server_state);
        assert_eq!(
            ModuleState::STOPPED,
            agent_status
                .get_module_status(AgentStatusModule::ProxyServer)
                .await
                .status,
        );
        let after = agent_status
            .get_module_status(AgentStatusModule::ProxyListener(port))
            .await;
        assert_eq!(ModuleState::UNKNOWN, after.status);
        let _retired_port = TcpListener::bind(("127.0.0.1", port)).await.unwrap();

        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        assert_eq!(Some(candidate_port), coordinator.last_selected_local_port);
        assert!(!should_reconcile_proxy_port(
            &runtime_status(&coordinator),
            coordinator.last_selected_local_port,
        ));
    }

    #[tokio::test]
    async fn policy_update_failure_without_previous_runtime_keeps_new_listener() {
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, 0).await;
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        agent_status
            .set_module_state(ModuleState::STOPPED, AgentStatusModule::ProxyServer)
            .await
            .unwrap();
        let mut updates = agent_status.subscribe_runtime_status();
        updates.borrow_and_update();
        let redirector_state = coordinator.shared_state.get_redirector_shared_state();
        redirector_state
            .set_local_port(crate::common::constants::PROXY_AGENT_PORT)
            .await
            .unwrap();

        assert!(coordinator.handoff_proxy_server(0, true).await);
        let selected = coordinator.proxy_server_runtime.as_ref().unwrap();
        assert_eq!(0, selected.local_port);
        assert!(selected.listener_committed.is_cancelled());
        assert_eq!(0, redirector_state.get_local_port().await.unwrap());
        assert!(updates.has_changed().unwrap());
        assert_eq!(ModuleState::RUNNING, updates.borrow().proxy_server_state);
        assert_eq!(
            ModuleState::RUNNING,
            agent_status
                .get_module_status(AgentStatusModule::ProxyServer)
                .await
                .status,
        );
        assert_eq!(
            ModuleState::RUNNING,
            agent_status
                .get_module_status(AgentStatusModule::ProxyListener(0))
                .await
                .status,
        );
        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
        wait_for_proxy_state(&coordinator, ModuleState::STOPPED).await;
    }

    #[tokio::test]
    async fn startup_timeout_returns_owned_runtime_until_explicit_cleanup() {
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = occupied.local_addr().unwrap().port();
        let mut coordinator = coordinator();
        set_desired_port(&coordinator, port).await;

        let (runtime, ready) = coordinator
            .start_proxy_runtime(port, Some(Duration::from_millis(20)))
            .await;
        assert!(!ready);
        assert_eq!(port, runtime.local_port);
        assert!(runtime.thread.is_some());
        assert!(!runtime.cancellation_token.is_cancelled());
        coordinator.proxy_server_runtime = Some(runtime);
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        assert_eq!(
            ModuleState::STARTING,
            agent_status
                .get_module_status(AgentStatusModule::ProxyServer)
                .await
                .status,
        );

        tokio::time::timeout(
            Duration::from_secs(2),
            coordinator.stop_proxy_server("Test cleanup.".to_string()),
        )
        .await
        .unwrap();
        assert!(coordinator.proxy_server_runtime.is_none());
        wait_for_proxy_state(&coordinator, ModuleState::STOPPED).await;
    }

    #[tokio::test]
    async fn initial_listener_does_not_override_requested_port() {
        let mut coordinator = coordinator();
        let desired_port = crate::common::constants::PROXY_AGENT_PORT + 1;
        set_desired_port(&coordinator, desired_port).await;
        coordinator.start_proxy_server(0).await;
        let agent_status = coordinator.shared_state.get_agent_status_shared_state();
        let snapshot = agent_status.subscribe_runtime_status().borrow().clone();
        assert_eq!(desired_port, snapshot.desired_local_port);
        assert_eq!(ModuleState::UNKNOWN, snapshot.proxy_server_state);
        assert_eq!(
            ModuleState::UNKNOWN,
            agent_status
                .get_module_status(AgentStatusModule::ProxyServer)
                .await
                .status,
        );
        coordinator
            .stop_proxy_server("Test cleanup.".to_string())
            .await;
    }

    fn status(
        soft_audit_enabled: bool,
        proxy_server_state: ModuleState,
        redirector_state: ModuleState,
    ) -> RuntimeStatusSnapshot {
        RuntimeStatusSnapshot {
            soft_audit_enabled,
            proxy_server_state,
            redirector_state,
            desired_local_port: crate::common::constants::PROXY_AGENT_PORT,
        }
    }

    #[test]
    fn running_pair_requires_no_action() {
        assert_eq!(
            PairAction::None,
            evaluate_status(
                &status(false, ModuleState::RUNNING, ModuleState::RUNNING,),
                true,
            )
        );
        assert_eq!(
            PairAction::None,
            evaluate_status(
                &status(true, ModuleState::RUNNING, ModuleState::RUNNING,),
                false,
            )
        );
    }

    #[test]
    fn soft_audit_stops_a_non_running_pair() {
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(
                &status(true, ModuleState::RUNNING, ModuleState::STOPPED,),
                false,
            )
        );
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(
                &status(true, ModuleState::STOPPED, ModuleState::STOPPED,),
                true,
            )
        );
    }

    #[test]
    fn disabling_soft_audit_restarts_a_non_running_pair_once() {
        assert_eq!(
            PairAction::StartPair,
            evaluate_status(
                &status(false, ModuleState::STOPPED, ModuleState::RUNNING,),
                true,
            )
        );
        assert_eq!(
            PairAction::None,
            evaluate_status(
                &status(false, ModuleState::STOPPED, ModuleState::RUNNING,),
                false,
            )
        );
    }

    #[test]
    fn proxy_port_change_is_reconciled_while_redirector_is_stopped() {
        let mut status = status(false, ModuleState::RUNNING, ModuleState::STOPPED);
        status.desired_local_port = 3081;

        assert!(should_reconcile_proxy_port(&status, Some(3080)));
    }

    #[test]
    fn changed_port_is_reconciled_before_any_listener_is_selected() {
        let mut status = status(false, ModuleState::STOPPED, ModuleState::RUNNING);
        status.desired_local_port = 3081;

        assert!(should_reconcile_proxy_port(&status, None));
        status.desired_local_port = crate::common::constants::PROXY_AGENT_PORT;
        assert!(!should_reconcile_proxy_port(&status, None));
    }

    #[test]
    fn soft_audit_does_not_suppress_proxy_port_reconciliation() {
        let mut status = status(true, ModuleState::STOPPED, ModuleState::STOPPED);
        status.desired_local_port = 3081;

        assert!(should_reconcile_proxy_port(&status, Some(3080)));
        assert!(should_reconcile_proxy_port(&status, None));
        assert!(!should_reconcile_proxy_port(&status, Some(3081)));
    }

    #[test]
    fn returning_to_default_port_is_reconciled_after_custom_port_selection() {
        let status = status(true, ModuleState::STOPPED, ModuleState::STOPPED);
        assert!(should_reconcile_proxy_port(&status, Some(3081)));
        assert!(!should_reconcile_proxy_port(
            &status,
            Some(crate::common::constants::PROXY_AGENT_PORT),
        ));
    }

    #[test]
    fn soft_audit_transition_stops_then_restarts_pair_once() {
        let mut previous_soft_audit_enabled = false;

        let enabled_with_stopped_pair = status(true, ModuleState::STOPPED, ModuleState::STOPPED);
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(&enabled_with_stopped_pair, previous_soft_audit_enabled)
        );
        previous_soft_audit_enabled = enabled_with_stopped_pair.soft_audit_enabled;

        let enabled_with_partially_stopped_pair =
            status(true, ModuleState::RUNNING, ModuleState::STOPPED);
        assert_eq!(
            PairAction::StopPairForSoftAudit,
            evaluate_status(
                &enabled_with_partially_stopped_pair,
                previous_soft_audit_enabled
            )
        );
        previous_soft_audit_enabled = enabled_with_partially_stopped_pair.soft_audit_enabled;

        let disabled_with_stopped_pair = status(false, ModuleState::STOPPED, ModuleState::STOPPED);
        assert_eq!(
            PairAction::StartPair,
            evaluate_status(&disabled_with_stopped_pair, previous_soft_audit_enabled)
        );
        previous_soft_audit_enabled = disabled_with_stopped_pair.soft_audit_enabled;

        assert_eq!(
            PairAction::None,
            evaluate_status(&disabled_with_stopped_pair, previous_soft_audit_enabled)
        );
    }

    #[test]
    fn ultimate_state_requires_both_modules_to_be_running_or_stopped() {
        assert!(
            !status(false, ModuleState::STARTING, ModuleState::RUNNING).both_at_ultimate_state()
        );
        assert!(
            !status(false, ModuleState::STOPPED, ModuleState::STARTING).both_at_ultimate_state()
        );
        assert!(
            !status(false, ModuleState::STARTING, ModuleState::STOPPED).both_at_ultimate_state()
        );
        assert!(!status(false, ModuleState::RUNNING, ModuleState::UNKNOWN).both_at_ultimate_state());
        assert!(status(false, ModuleState::RUNNING, ModuleState::STOPPED).both_at_ultimate_state());
        assert!(status(false, ModuleState::STOPPED, ModuleState::STOPPED).both_at_ultimate_state());
    }

    #[test]
    fn starting_module_is_not_actionable_before_timeout() {
        let now = Instant::now();
        let mut starting_since = Some(now - STARTING_TIMEOUT + Duration::from_secs(1));

        assert!(!starting_timed_out(
            &ModuleState::STARTING,
            &mut starting_since,
            now,
            STARTING_TIMEOUT,
        ));
    }

    #[test]
    fn starting_module_is_stopped_after_timeout() {
        let now = Instant::now();
        let mut starting_since = Some(now - STARTING_TIMEOUT);

        assert!(starting_timed_out(
            &ModuleState::STARTING,
            &mut starting_since,
            now,
            STARTING_TIMEOUT,
        ));

        assert!(!starting_timed_out(
            &ModuleState::RUNNING,
            &mut starting_since,
            now,
            STARTING_TIMEOUT,
        ));
        assert_eq!(None, starting_since);
    }
}
