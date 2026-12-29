// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! This module is responsible for starting the proxy server and handling incoming requests.
//! It listens on a specified port and forwards the requests to the target server,
//!  then forward the response from the target server and sends it back to the client.
//! It also handles the provision state check request.
//! Retiring listeners stop accepting immediately and drain active connections for up to 30 seconds.
//! It uses the `hyper` crate to handle the HTTP requests and responses,
//!  uses the `tower` crate to limit the incoming request body size.
//!
//! Example:
//! ```rust
//! use crate::common::config;
//! use crate::proxy::proxy_server;
//! use crate::shared_state::SharedState;
//!
//! let shared_state = SharedState::start_all();
//! let port = config::get_proxy_port();
//! let proxy_server = proxy_server::ProxyServer::new(port, &shared_state);
//! tokio::spawn(proxy_server.start());
//! ```

use super::connection_limits::{self, Activity, Admission, Lease, TrackedIo};
use super::proxy_authorizer::AuthorizeResult;
use super::proxy_connection::{ConnectionLogger, HttpConnectionContext, TcpConnectionContext};
use crate::common::config;
use crate::common::{constants, error::Error, helpers, logger, result::Result};
use crate::proxy::{proxy_authorizer, proxy_summary::ProxySummary, Claims};
use crate::shared_state::access_control_wrapper::AccessControlSharedState;
use crate::shared_state::agent_status_wrapper::{AgentStatusModule, AgentStatusSharedState};
use crate::shared_state::connection_summary_wrapper::ConnectionSummarySharedState;
use crate::shared_state::key_keeper_wrapper::KeyKeeperSharedState;
use crate::shared_state::provision_wrapper::ProvisionSharedState;
use crate::shared_state::proxy_server_wrapper::ProxyServerSharedState;
use crate::shared_state::redirector_wrapper::RedirectorSharedState;
use crate::shared_state::{EventThreadsSharedState, SharedState};
use crate::{provision, proxy_agent_status};
use http_body_util::Full;
use http_body_util::{combinators::BoxBody, BodyExt};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderName, HeaderValue};
use hyper::service::service_fn;
use hyper::Method;
use hyper::StatusCode;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use proxy_agent_shared::common_state::CommonState;
use proxy_agent_shared::error::HyperErrorType;
use proxy_agent_shared::hyper_client;
use proxy_agent_shared::logger::LoggerLevel;
use proxy_agent_shared::misc_helpers;
use proxy_agent_shared::proxy_agent_aggregate_status::ModuleState;
use proxy_agent_shared::telemetry::event_logger;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinSet};
use tokio_util::sync::CancellationToken;
use tower::Service;
use tower_http::{body::Limited, limit::RequestBodyLimitLayer};

const REQUEST_BODY_LOW_LIMIT_SIZE: usize = 1024 * 100; // 100KB
const REQUEST_BODY_LARGE_LIMIT_SIZE: usize = 1024 * REQUEST_BODY_LOW_LIMIT_SIZE; // 100MB
const START_LISTENER_RETRY_COUNT: u16 = 5;
const START_LISTENER_RETRY_SLEEP_DURATION: Duration = Duration::from_secs(1);
// Timeout duration for draining connections before forcefully shutting down.
const CONNECTION_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
// Minimum interval between summaries of an ongoing accept-failure streak. Also used
// as the elapsed-time threshold for diagnostic degradation on a later failed accept.
const ACCEPT_REPORT_INTERVAL: Duration = Duration::from_secs(30);

/// Rate-bounded overload telemetry, independent of OS accept failures and diagnostic health.
#[derive(Default)]
struct AdmissionRejections {
    /// Delta since the previous summary, including rejections suppressed from logging.
    unreported: u64,
    /// Not reset by a successful admission, avoiding first-failure spam under flapping load.
    next_report: Option<tokio::time::Instant>,
}

impl AdmissionRejections {
    /// Counts a rejected socket and reports immediately or after the 30-second quiet window.
    fn record(&mut self, port: u16) -> Option<String> {
        self.unreported = self.unreported.saturating_add(1);
        self.report(port, false)
    }

    /// Flushes a delta when due, or at retirement. No per-peer metadata is retained/logged.
    /// A quiet tail remains buffered until another rejection or listener retirement.
    fn report(&mut self, port: u16, retiring: bool) -> Option<String> {
        let now = tokio::time::Instant::now();
        if self.unreported == 0
            || (!retiring && self.next_report.is_some_and(|deadline| now < deadline))
        {
            return None;
        }
        let rejected = std::mem::take(&mut self.unreported);
        self.next_report = Some(now + ACCEPT_REPORT_INTERVAL);
        Some(format!(
            "Proxy connection admission rejected: port={port}, rejected={rejected}, reason=capacity_exhausted, retiring={retiring}"
        ))
    }
}

// Per-listener retry and reporting state. Every accept error belongs to the same streak
// until a successful accept resets it; classification changes the label, not retry policy.
// This state never changes authorization, ModuleState, or the coordinator's fallback rules.
struct AcceptFailures {
    // First failure in the current streak; None means no recovery event is needed.
    started: Option<tokio::time::Instant>,
    // Last emitted error/summary, used to suppress repeated messages within the interval.
    last_report: tokio::time::Instant,
    // Absolute retry deadline retained across unrelated select wakeups and task reaping.
    retry_at: tokio::time::Instant,
    // Delay for the next attempt: starts at 100 ms and doubles up to five seconds.
    delay: Duration,
    // Saturating count of all failures in this streak, including those actually logged.
    total: u64,
    // Failures not logged since the previous report; excludes the reporting failure itself.
    suppressed: u64,
    // Diagnostic threshold crossed on a failed accept, not an independent timer callback.
    degraded: bool,
}

impl AcceptFailures {
    // Creates an immediately eligible first attempt with no outstanding failure history.
    fn new() -> Self {
        let now = tokio::time::Instant::now();
        Self {
            started: None,
            last_report: now,
            retry_at: now,
            delay: Duration::ZERO,
            total: 0,
            suppressed: 0,
            degraded: false,
        }
    }

    // Advances retry/health state on every error, even when logging is suppressed.
    // Returns a message for the first failure or an elapsed reporting interval; None
    // means only the log was suppressed, not that the error or backoff was ignored.
    fn record(&mut self, error: &std::io::Error, port: u16) -> Option<String> {
        let now = tokio::time::Instant::now();
        let first = self.started.is_none();
        let started = *self.started.get_or_insert(now);
        self.total = self.total.saturating_add(1);
        self.delay = (self.delay * 2)
            .max(Duration::from_millis(100))
            .min(Duration::from_secs(5));
        self.retry_at = now + self.delay;
        self.degraded = now.duration_since(started) >= ACCEPT_REPORT_INTERVAL;
        if first || now.duration_since(self.last_report) >= ACCEPT_REPORT_INTERVAL {
            self.last_report = now;
            let message = format!(
                "Failed to accept connection: {error}; port={port}, class={}, failures={}, suppressed={}, duration_ms={}, retry_ms={}",
                Self::classify(error), self.total, self.suppressed,
                now.duration_since(started).as_millis(), self.delay.as_millis(),
            );
            self.suppressed = 0;
            Some(message)
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        }
    }

    // Uses native OS codes to distinguish per-process/system descriptor exhaustion
    // (Unix EMFILE/ENFILE or Winsock WSAEMFILE=10024). Other accept failures still
    // receive the same bounded backoff and reporting rather than spinning immediately.
    fn classify(error: &std::io::Error) -> &'static str {
        #[cfg(not(windows))]
        if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
            return "descriptor_exhaustion";
        }
        #[cfg(windows)]
        if error.raw_os_error() == Some(10024) {
            return "descriptor_exhaustion";
        }
        "other"
    }

    // Produces one recovery summary on the next successful accept, including any
    // suppressed tail, then clears delay/counts/health for the following streak.
    // This observes acceptance only; it does not claim that request forwarding succeeded.
    fn recover(&mut self, port: u16) -> Option<String> {
        let started = self.started?;
        let message = format!(
            "Proxy accept recovered: port={port}, failures={}, suppressed={}, duration_ms={}",
            self.total,
            self.suppressed,
            started.elapsed().as_millis(),
        );
        *self = Self::new();
        Some(message)
    }
}

/// Type alias for the channel used to signal when the listener is ready.
/// It sends a Result indicating proxy http listener starts successfully or an error message.
type ListenerReadySender = oneshot::Sender<std::result::Result<(), String>>;

#[derive(Clone)]
pub struct ProxyServer {
    port: u16,
    service_cancellation_token: CancellationToken,
    listener_cancellation_token: CancellationToken,
    key_keeper_shared_state: KeyKeeperSharedState,
    common_state: CommonState,
    provision_shared_state: ProvisionSharedState,
    agent_status_shared_state: AgentStatusSharedState,
    redirector_shared_state: RedirectorSharedState,
    proxy_server_shared_state: ProxyServerSharedState,
    access_control_shared_state: AccessControlSharedState,
    connection_summary_shared_state: ConnectionSummarySharedState,
    listener_ready: Arc<Mutex<Option<ListenerReadySender>>>,
    /// One-shot provisioning approval signal; cancellation permits `provision::listener_started`.
    /// Does not gate binding, accepting connections, or per-port status publication.
    listener_committed: CancellationToken,
}

impl ProxyServer {
    pub fn new(
        port: u16,
        shared_state: &SharedState,
        listener_cancellation_token: CancellationToken,
    ) -> Self {
        let (server, committed) =
            Self::new_managed(port, shared_state, listener_cancellation_token, None);
        committed.cancel();
        server
    }

    pub(crate) fn new_managed(
        port: u16,
        shared_state: &SharedState,
        listener_cancellation_token: CancellationToken,
        listener_ready: Option<ListenerReadySender>,
    ) -> (Self, CancellationToken) {
        let listener_committed = CancellationToken::new();
        let server = ProxyServer {
            port,
            service_cancellation_token: shared_state.get_cancellation_token(),
            listener_cancellation_token,
            key_keeper_shared_state: shared_state.get_key_keeper_shared_state(),
            common_state: shared_state.get_common_state(),
            provision_shared_state: shared_state.get_provision_shared_state(),
            agent_status_shared_state: shared_state.get_agent_status_shared_state(),
            redirector_shared_state: shared_state.get_redirector_shared_state(),
            proxy_server_shared_state: shared_state.get_proxy_server_shared_state(),
            access_control_shared_state: shared_state.get_access_control_shared_state(),
            connection_summary_shared_state: shared_state.get_connection_summary_shared_state(),
            // Channel used to signal when the listener is ready or encounters an error.
            // Wrapped in a Mutex to allow safe concurrent access.
            listener_ready: Arc::new(Mutex::new(listener_ready)),
            listener_committed: listener_committed.clone(),
        };
        (server, listener_committed)
    }

    /// Starts the proxy server on an isolated Tokio runtime.
    /// Listener cancellation closes the socket, then drains connections before dropping the runtime.
    pub fn start_on_dedicated_runtime(self) -> std::io::Result<std::thread::JoinHandle<()>> {
        let worker_threads = config::get_proxy_server_runtime_worker_threads();
        let coordinator_runtime = tokio::runtime::Handle::current();

        std::thread::Builder::new()
            .name("proxy-server-runtime".to_string())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(worker_threads)
                    .thread_name("proxy-server-worker")
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        let message =
                            format!("Failed to create the proxy server Tokio runtime: {e}");
                        logger::write_error(message.clone());
                        coordinator_runtime.block_on(
                            self.set_listener_status(ModuleState::STOPPED, message.clone()),
                        );
                        self.signal_listener_ready(Err(message));
                        return;
                    }
                };

                logger::write_information(format!(
                    "Started dedicated proxy server Tokio runtime with {worker_threads} worker threads."
                ));
                runtime.block_on(self.start());
            })
    }

    /// start listener at the given address with retry logic if the address is in use
    async fn start_listener_with_retry(
        addr: &str,
        retry_count: u16,
        sleep_duration: Duration,
    ) -> Result<TcpListener> {
        for i in 0..retry_count {
            let listener = TcpListener::bind(addr).await;
            match listener {
                Ok(l) => {
                    return Ok(l);
                }
                Err(e) => match e.kind() {
                    std::io::ErrorKind::AddrInUse => {
                        let message = format!(
                        "Failed bind to '{}' with error 'AddrInUse', wait '{:#?}' and retrying {}.",
                        addr, sleep_duration, (i+1)
                    );
                        logger::write_warning(message);
                        tokio::time::sleep(sleep_duration).await;
                        continue;
                    }
                    _ => {
                        // other error, return it
                        return Err(Error::Io(format!("Failed to bind TcpListener '{addr}'"), e));
                    }
                },
            }
        }

        // one more effort try bind to the addr
        TcpListener::bind(addr)
            .await
            .map_err(|e| Error::Io(format!("Failed to bind TcpListener '{addr}'"), e))
    }

    pub async fn start(&self) {
        // All listeners clone the same process-wide semaphore, including old and new
        // ports during handoff. A cached limit-query/capacity error is a startup failure,
        // not permission to accept connections without resource accounting.
        let budget = match &*connection_limits::CONNECTION_BUDGET {
            Ok(budget) => budget.clone(),
            Err(message) => {
                logger::write_error(message.clone());
                self.set_listener_status(ModuleState::STOPPED, message.clone())
                    .await;
                self.signal_listener_ready(Err(message.clone()));
                return;
            }
        };
        let standalone = self.listener_ready.lock().unwrap().is_none();
        if standalone {
            if let Err(e) = self
                .agent_status_shared_state
                .set_desired_local_port(self.port)
                .await
            {
                logger::write_warning(format!("Failed to select standalone proxy listener: {e}"));
            }
        }
        let addr = format!("{}:{}", std::net::Ipv4Addr::LOCALHOST, self.port);
        logger::write_information(format!("Start proxy listener at '{addr}'.",));

        let listener_result = tokio::select! {
            biased;
            _ = self.listener_cancellation_token.cancelled() => {
                let message = "Proxy listener cancelled during startup.".to_string();
                self.set_listener_status(ModuleState::STOPPED, message.clone()).await;
                self.signal_listener_ready(Err(message));
                return;
            }
            result = Self::start_listener_with_retry(
                &addr,
                START_LISTENER_RETRY_COUNT,
                START_LISTENER_RETRY_SLEEP_DURATION,
            ) => result,
        };
        let listener = match listener_result {
            Ok(listener) => listener,
            Err(e) => {
                let message = e.to_string();
                self.set_listener_status(ModuleState::STOPPED, message.clone())
                    .await;
                self.signal_listener_ready(Err(message.clone()));

                // send this critical error to event logger
                event_logger::write_event(
                    LoggerLevel::Warn,
                    message,
                    "start",
                    "proxy_server",
                    logger::AGENT_LOGGER_KEY,
                );

                return;
            }
        };

        let task = format!(
            "Started proxy listener on port: {}, ready to accept requests",
            self.port
        );
        let message =
            helpers::write_startup_event(&task, "start", "proxy_server", logger::AGENT_LOGGER_KEY);
        self.set_listener_status(ModuleState::RUNNING, message)
            .await;
        self.signal_listener_ready(Ok(()));
        // Publish health only after RUNNING is established. This is diagnostic detail,
        // separate from the readiness signal and the later provisioning commitment.
        self.set_accept_health(false).await;

        let mut provisioned = false;
        let mut connection_tasks = JoinSet::new();
        let mut accept_failures = AcceptFailures::new();
        let mut admission_rejections = AdmissionRejections::default();
        // Keep this future alive across select iterations: rebuilding it on every task
        // completion would restart its retry wait. It never waits for admission capacity.
        let mut next_accept = Box::pin(connection_limits::accept_with_budget(
            &listener,
            budget.clone(),
            accept_failures.retry_at,
        ));
        // We start a loop to continuously accept incoming connections
        loop {
            tokio::select! {
                // use biased select to prioritize the actions in order
                biased;
                _ = self.listener_cancellation_token.cancelled() => {
                    logger::write_warning(format!("cancellation token signal received, stop the listener on port: {}."  , self.port));
                    break;
                }

                _ = self.listener_committed.cancelled(), if !provisioned => {
                    provisioned = true;
                    provision::listener_started(EventThreadsSharedState {
                        cancellation_token: self.service_cancellation_token.clone(),
                        common_state: self.common_state.clone(),
                        access_control_shared_state: self.access_control_shared_state.clone(),
                        redirector_shared_state: self.redirector_shared_state.clone(),
                        key_keeper_shared_state: self.key_keeper_shared_state.clone(),
                        provision_shared_state: self.provision_shared_state.clone(),
                        agent_status_shared_state: self.agent_status_shared_state.clone(),
                        connection_summary_shared_state: self.connection_summary_shared_state.clone(),
                    }).await;
                }

                Some(result) = connection_tasks.join_next(), if !connection_tasks.is_empty() => {
                    Self::log_connection_task_result(result);
                }

                result = &mut next_accept => {
                    match result {
                        Ok(admission) =>{
                           // Clear only the accept-failure streak; forwarding/authorization
                           // remain the connection task's responsibility. An overload rejection
                           // also proves accept resumed, not that forwarding succeeded.
                           if let Some(message) = accept_failures.recover(self.port) {
                               event_logger::write_event(LoggerLevel::Info, message, "accept_recovered", "proxy_server", logger::AGENT_LOGGER_KEY);
                               self.set_accept_health(false).await;
                           }
                           match admission {
                               Admission::Admitted(stream, client_addr, lease) => {
                                   self.handle_new_tcp_connection(stream, client_addr, lease, &mut connection_tasks).await;
                               }
                               Admission::Rejected => {
                                   if let Some(message) = admission_rejections.record(self.port) {
                                       logger::write_warning(message);
                                   }
                               }
                           }
                        },
                        Err(e) => {
                            let was_degraded = accept_failures.degraded;
                            if let Some(message) = accept_failures.record(&e, self.port) {
                                logger::write_error(message);
                            }
                            if accept_failures.degraded && !was_degraded {
                                // Publish once per transition; do not mark the listener STOPPED
                                // or cause soft-audit fallback merely because accepts are failing.
                                self.set_accept_health(true).await;
                            }
                        }
                    }
                    // A completed async future cannot be polled again. Rearm after BOTH
                    // success and error, using either the reset or newly backed-off deadline.
                    next_accept = Box::pin(connection_limits::accept_with_budget(
                        &listener, budget.clone(), accept_failures.retry_at,
                    ));
                }
            }
        }

        // Cancel pending accept and its borrow before closing the listening socket.
        drop(next_accept);
        drop(listener);
        if let Some(message) = admission_rejections.report(self.port, true) {
            logger::write_warning(message);
        }
        if let Err(e) = self
            .agent_status_shared_state
            .set_module_state(
                ModuleState::STOPPED,
                AgentStatusModule::ProxyListener(self.port),
            )
            .await
        {
            logger::write_warning(format!("Failed to set listener state: {e}"));
        }
        Self::drain_connections(&mut connection_tasks, CONNECTION_DRAIN_TIMEOUT).await;
    }

    // Updates per-port diagnostic health without changing lifecycle state or fallback.
    // The status actor ignores non-running/untracked entries; publication errors are logged.
    async fn set_accept_health(&self, degraded: bool) {
        if let Err(e) = self
            .agent_status_shared_state
            .set_accept_health(self.port, degraded)
            .await
        {
            logger::write_warning(format!("Failed to set accept health: {e}"));
        }
    }

    fn log_connection_task_result(result: std::result::Result<(), JoinError>) {
        if let Err(e) = result {
            logger::write_warning(format!("Proxy connection task failed: {e}"));
        }
    }

    async fn drain_connections(connection_tasks: &mut JoinSet<()>, timeout: Duration) {
        if tokio::time::timeout(timeout, async {
            while let Some(result) = connection_tasks.join_next().await {
                Self::log_connection_task_result(result);
            }
        })
        .await
        .is_err()
        {
            logger::write_warning(format!(
                "Proxy connection drain timed out after {timeout:?}; aborting {} remaining connections.",
                connection_tasks.len(),
            ));
            connection_tasks.abort_all();
            while let Some(result) = connection_tasks.join_next().await {
                Self::log_connection_task_result(result);
            }
        }
    }

    async fn set_listener_status(&self, state: ModuleState, message: String) {
        if let Err(e) = self
            .agent_status_shared_state
            .set_module_status_message(message, AgentStatusModule::ProxyListener(self.port))
            .await
        {
            logger::write_warning(format!("Failed to set listener status message: {e}"));
        }
        if let Err(e) = self
            .agent_status_shared_state
            .set_module_state(state, AgentStatusModule::ProxyListener(self.port))
            .await
        {
            logger::write_warning(format!("Failed to set listener state: {e}"));
        }
    }

    fn signal_listener_ready(&self, result: std::result::Result<(), String>) {
        if let Some(sender) = self.listener_ready.lock().unwrap().take() {
            let _ = sender.send(result);
        }
    }

    // Moves one admitted stream into the JoinSet so listener retirement can drain or abort it.
    // The lease covers both proxy legs; each socket owner retains a clone until destruction,
    // including an upstream driver whose cancellation has been requested but not yet polled.
    async fn handle_new_tcp_connection(
        &self,
        stream: TcpStream,
        client_addr: std::net::SocketAddr,
        lease: Lease,
        connection_tasks: &mut JoinSet<()>,
    ) {
        // Windows audit fallback needs the original socket identifier before wrapping.
        #[cfg(windows)]
        let raw_socket_id = Self::get_stream_raw_socket_id(&stream);
        // Downstream reads/writes share activity with the upstream; false means writes on
        // this leg deliver response data, not upload bytes that extend response-header waits.
        let activity = Activity::new();
        let stream = TrackedIo::new(stream, activity.clone(), Some(lease.clone()), false);
        let tcp_connection_id = match self
            .agent_status_shared_state
            .increase_tcp_connection_count()
            .await
        {
            Ok(id) => id,
            Err(e) => {
                ConnectionLogger::new(0, 0).write(
                    LoggerLevel::Error,
                    format!("Failed to increase tcp connection count: {e}"),
                );
                // Returning drops the wrapped stream and local lease; no connection task
                // or upstream socket has been created on this bookkeeping-failure path.
                return;
            }
        };
        let mut tcp_connection_logger = ConnectionLogger::new(tcp_connection_id, 0);
        tcp_connection_logger.write(
            LoggerLevel::Trace,
            format!("Accepted new tcp connection [{tcp_connection_id}]."),
        );

        connection_tasks.spawn({
            let cloned_proxy_server = self.clone();
            async move {
                let mut tcp_connection_logger = tcp_connection_logger;
                // Construct a lazy initialization future. Its timeout includes audit/identity
                // work and upstream connect/handshake, not just the TCP connect syscall.
                let initialization = TcpConnectionContext::new(
                    tcp_connection_id,
                    client_addr,
                    cloned_proxy_server.redirector_shared_state.clone(),
                    cloned_proxy_server.proxy_server_shared_state.clone(),
                    activity.clone(),
                    lease,
                    #[cfg(windows)]
                    raw_socket_id,
                );
                // Already accepted connections may initialize and serve their queued first
                // request during retirement. Initialization remains bounded by 10 seconds;
                // the outer JoinSet drain bounds the entire retired connection's lifetime.
                let tcp_connection_context =
                    match tokio::time::timeout(connection_limits::CONNECT_TIMEOUT, initialization)
                        .await
                    {
                        // A context can contain an upstream error; normal request handling
                        // remains responsible for it. Err here is only the elapsed deadline.
                        Ok(context) => context,
                        Err(_) => {
                            tcp_connection_logger.write(
                                LoggerLevel::Warn,
                                "Proxy connection initialization timed out".to_string(),
                            );
                            return;
                        }
                    };

                let cloned_tcp_connection_context = tcp_connection_context.clone();
                let listener_cancellation_token =
                    cloned_proxy_server.listener_cancellation_token.clone();
                // move client addr, cloned std stream and shared_state to the service_fn
                let service = service_fn(move |req| {
                    // use tower service as middleware to limit the request body size
                    let low_limit_layer = RequestBodyLimitLayer::new(REQUEST_BODY_LOW_LIMIT_SIZE);
                    let large_limit_layer =
                        RequestBodyLimitLayer::new(REQUEST_BODY_LARGE_LIMIT_SIZE);
                    let low_limited_tower_service =
                        tower::ServiceBuilder::new().layer(low_limit_layer);
                    let large_limited_tower_service =
                        tower::ServiceBuilder::new().layer(large_limit_layer);
                    let tower_service_layer =
                        if hyper_client::should_skip_sig(req.method(), req.uri()) {
                            // skip signature check for large request
                            large_limited_tower_service.clone()
                        } else {
                            // use low limit for normal request
                            low_limited_tower_service.clone()
                        };

                    let cloned_proxy_server = cloned_proxy_server.clone();
                    let cloned_tcp_connection_context = cloned_tcp_connection_context.clone();
                    let mut tower_service =
                        tower_service_layer.service_fn(move |req: Request<_>| {
                            let cloned_proxy_server = cloned_proxy_server.clone();
                            cloned_proxy_server
                                .handle_new_http_request(req, cloned_tcp_connection_context.clone())
                        });
                    tower_service.call(req)
                });

                // Preserve the established connection during graceful listener retirement,
                // subject to inactivity and the JoinSet's outer drain deadline.
                if let Err(e) = Self::serve_http_connection(
                    stream,
                    service,
                    listener_cancellation_token,
                    activity,
                )
                .await
                {
                    tcp_connection_logger.write(
                        LoggerLevel::Warn,
                        format!("ProxyListener serve_connection error: {e:?}"),
                    );
                }
            }
        });
    }

    // Drives one HTTP/1 connection over a generic transport (TrackedIo in production).
    // Header timing is per request; shared inactivity bounds stalls without imposing a
    // total lifetime on progressing request uploads or streamed response downloads.
    // Errors reach the caller's connection logger; exiting drops the service/context,
    // which requests upstream-driver cancellation and eventually releases its lease.
    async fn serve_http_connection<S, B, T>(
        stream: T,
        service: S,
        listener_cancellation_token: CancellationToken,
        activity: Activity,
    ) -> Result<()>
    where
        S: hyper::service::Service<Request<Incoming>, Response = Response<B>, Error = Error>
            + Send
            + 'static,
        S::Future: Send,
        B: hyper::body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut http = hyper::server::conn::http1::Builder::new();
        // Hyper 1.4 header_read_timeout takes a per-header Duration;
        // TokioTimer is required, otherwise Hyper panics. Expiration returns a Hyper error.
        // Reference: locally installed hyper-1.4.1/src/server/conn/http1.rs.
        http.timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(connection_limits::HEADER_TIMEOUT);
        // Header reads include waiting for the next keep-alive request. Once its headers
        // arrive, a large body is governed by progress/inactivity, not this header deadline.
        let connection = http
            .keep_alive(true)
            .serve_connection(TokioIo::new(stream), service);
        // Pin once so select! can poll the connection and graceful_shutdown can use the same future.
        tokio::pin!(connection);
        let serve = async {
            tokio::select! {
                // Prefer a completed result over simultaneous retirement. Otherwise,
                // graceful_shutdown prevents new requests while the current one finishes;
                // drain_connections owns the separate deadline for forced task abortion.
                biased;
                result = connection.as_mut() => result,
                _ = listener_cancellation_token.cancelled() => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            }
        };
        // This outer select is intentionally unbiased: it races normal/graceful serving
        // with a shared inactivity watchdog that still applies during retirement.
        // Activity on either socket refreshes it, allowing long progressing transfers;
        // expiry returns an explicit IO timeout rather than treating a stall as success.
        tokio::select! {
            result = serve => result.map_err(|e| Error::Hyper(HyperErrorType::Custom("Serve proxy connection".to_string(), e))),
            _ = activity.inactive(connection_limits::INACTIVITY_TIMEOUT) => {
                Err(Error::Io("Proxy connection inactivity timeout".to_string(), std::io::ErrorKind::TimedOut.into()))
            }
        }
    }

    #[cfg(windows)]
    fn get_stream_raw_socket_id(stream: &TcpStream) -> usize {
        use std::os::windows::io::AsRawSocket;
        stream.as_raw_socket() as usize
    }

    async fn handle_new_http_request(
        self,
        request: Request<Limited<hyper::body::Incoming>>,
        mut tcp_connection_context: TcpConnectionContext,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        let connection_id = match self
            .agent_status_shared_state
            .increase_connection_count()
            .await
        {
            Ok(id) => id,
            Err(e) => {
                tcp_connection_context.log(
                    LoggerLevel::Error,
                    format!("Failed to increase connection count: {e}"),
                );
                return Ok(Self::closed_response(StatusCode::INTERNAL_SERVER_ERROR));
            }
        };

        let mut http_connection_context = HttpConnectionContext::new(
            connection_id,
            request.method().clone(),
            request.uri().clone(),
            tcp_connection_context.clone(),
        );
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Got request from {} for {} {}",
                tcp_connection_context.client_addr,
                http_connection_context.method,
                http_connection_context.url
            ),
        );

        // Explicit method allow-list. GPA is an HTTP/1.1 forward proxy for a
        // fixed set of fabric endpoints, so it must reject:
        //   * CONNECT — accepting it would turn GPA into a generic outbound TCP
        //     tunnel and bypass the per-endpoint authorization + signing logic.
        //   * TRACE   — GPA injects an HMAC `x-ms-azure-host-authorization`
        //     signature and `x-ms-azure-host-claims` before forwarding; a TRACE
        //     would cause the upstream to echo those secrets back to the local
        //     (potentially unprivileged) caller.
        //   * Any non-standard verb — defense in depth against request smuggling
        //     and unexpected upstream behavior on unknown tokens.
        // Reject *before* any auth/upstream lookup so attackers cannot pivot
        // through unsupported methods, and respond with an explicit 405 + Allow
        // (RFC 7231 §6.5.5) so clients and pen-test harnesses see a real status
        // line instead of a silent RST.
        if !Self::is_method_allowed(&http_connection_context.method) {
            let bad_method = http_connection_context.method.to_string();
            self.log_connection_summary(
                &mut http_connection_context,
                StatusCode::METHOD_NOT_ALLOWED,
                false,
                format!("Rejected unsupported HTTP method '{bad_method}'"),
            )
            .await;
            return Ok(Self::method_not_allowed_response());
        }

        if http_connection_context.has_nested_percent_encoding() {
            // If the proxied request contains nested percent encoding characters, we will return 404 Not Found to avoid potential security issues.
            self.log_connection_summary(
                &mut http_connection_context,
                StatusCode::NOT_FOUND,
                false,
                "Nested percent encoding found in the request, return NOT FOUND!".to_string(),
            )
            .await;
            return Ok(Self::closed_response(StatusCode::NOT_FOUND));
        }

        if http_connection_context.contains_traversal_characters() {
            // If the proxied request contains traversal characters, we will return 403 Forbidden to avoid potential security issues.
            self.log_connection_summary(
                &mut http_connection_context,
                StatusCode::FORBIDDEN,
                false,
                "Traversal characters found in the request, return FORBIDDEN!".to_string(),
            )
            .await;
            return Ok(Self::closed_response(StatusCode::FORBIDDEN));
        }

        if http_connection_context.url == provision::provision_query::PROVISION_URL_PATH {
            return self
                .handle_provision_state_check_request(
                    http_connection_context.get_logger_mut_ref(),
                    request,
                )
                .await;
        }

        if http_connection_context.url
            == proxy_agent_shared::proxy_agent_aggregate_status::STATUS_URL_PATH
        {
            return self
                .handle_status_request(
                    http_connection_context.get_logger_mut_ref(),
                    request,
                    tcp_connection_context.claims.as_ref(),
                )
                .await;
        }

        http_connection_context.log(
            LoggerLevel::Trace,
            "Getting destination IP and port.".to_string(),
        );
        let ip = match tcp_connection_context.destination_ip {
            Some(ip) => ip,
            None => {
                self.log_connection_summary(
                    &mut http_connection_context,
                    StatusCode::MISDIRECTED_REQUEST,
                    false,
                    "No remote destination_ip found in the request, return!".to_string(),
                )
                .await;
                return Ok(Self::closed_response(StatusCode::MISDIRECTED_REQUEST));
            }
        };
        let port = tcp_connection_context.destination_port;
        http_connection_context.log(
            LoggerLevel::Trace,
            "Getting claims from the tcp_connection_context.".to_string(),
        );
        let claims = match tcp_connection_context.claims {
            Some(c) => c.clone(),
            None => {
                self.log_connection_summary(
                    &mut http_connection_context,
                    StatusCode::MISDIRECTED_REQUEST,
                    true,
                    "No claims found in the request, return!".to_string(),
                )
                .await;
                return Ok(Self::closed_response(StatusCode::MISDIRECTED_REQUEST));
            }
        };
        http_connection_context.log(LoggerLevel::Trace, format!("Use lookup value:{ip}:{port}."));
        let claim_details: String = match serde_json::to_string(&claims) {
            Ok(json) => json,
            Err(e) => {
                self.log_connection_summary(
                    &mut http_connection_context,
                    StatusCode::MISDIRECTED_REQUEST,
                    false,
                    format!("Failed to get claims json string: {e}"),
                )
                .await;
                return Ok(Self::closed_response(StatusCode::MISDIRECTED_REQUEST));
            }
        };
        http_connection_context.log(LoggerLevel::Trace, claim_details.to_string());

        // authenticate the connection
        let access_control_rules = match proxy_authorizer::get_access_control_rules(
            ip.to_string(),
            port,
            self.access_control_shared_state.clone(),
        )
        .await
        {
            Ok(rules) => rules,
            Err(e) => {
                self.log_connection_summary(
                    &mut http_connection_context,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    false,
                    format!("Failed to get access control rules: {e}"),
                )
                .await;
                return Ok(Self::closed_response(StatusCode::INTERNAL_SERVER_ERROR));
            }
        };
        http_connection_context.log(LoggerLevel::Trace, "Authorizing the request.".to_string());
        let result = proxy_authorizer::authorize(
            ip.to_string(),
            port,
            http_connection_context.get_logger_mut_ref(),
            request.uri().clone(),
            request.method().clone(),
            claims.clone(),
            access_control_rules,
        );
        if result != AuthorizeResult::Ok {
            // log to authorize failed connection summary
            self.log_connection_summary(
                &mut http_connection_context,
                StatusCode::FORBIDDEN,
                true,
                "Authorize failed".to_string(),
            )
            .await;
            if result == AuthorizeResult::Forbidden {
                self.log_connection_summary(
                    &mut http_connection_context,
                    StatusCode::FORBIDDEN,
                    false,
                    format!("Block unauthorized request: {claim_details}"),
                )
                .await;
                return Ok(Self::closed_response(StatusCode::FORBIDDEN));
            }
        }

        http_connection_context.log(
            LoggerLevel::Trace,
            "Forwarding request to target server.".to_string(),
        );
        let mut proxy_request = request;

        // Add required headers
        let host_claims = format!(
            "{{ \"{}\": \"{}\"}}",
            hyper_client::CLAIMS_IS_ROOT,
            claims.runAsElevated
        );
        proxy_request.headers_mut().insert(
            HeaderName::from_static(hyper_client::CLAIMS_HEADER),
            match HeaderValue::from_str(&host_claims) {
                Ok(value) => value,
                Err(e) => {
                    http_connection_context.log(
                        LoggerLevel::Error,
                        format!("Failed to add claims header: {host_claims} with error: {e}"),
                    );
                    return Ok(Self::closed_response(StatusCode::BAD_GATEWAY));
                }
            },
        );
        proxy_request.headers_mut().insert(
            HeaderName::from_static(hyper_client::DATE_HEADER),
            match HeaderValue::from_str(&misc_helpers::get_date_time_rfc1123_string()) {
                Ok(value) => value,
                Err(e) => {
                    http_connection_context.log(
                        LoggerLevel::Error,
                        format!("Failed to add date header with error: {e}"),
                    );
                    return Ok(Self::closed_response(StatusCode::BAD_GATEWAY));
                }
            },
        );

        if http_connection_context.should_skip_sig() {
            http_connection_context.log(
                LoggerLevel::Trace,
                format!(
                    "Skip compute signature for the request for {} {}",
                    http_connection_context.method, http_connection_context.url
                ),
            );
        } else {
            return self
                .handle_request_with_signature(http_connection_context, proxy_request)
                .await;
        }

        // start new request to the Host endpoint
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Create new http request to the target server {} {}",
                http_connection_context.method, http_connection_context.url
            ),
        );

        let (head, body) = proxy_request.into_parts();
        // Stream the request body directly without buffering
        let request = Request::from_parts(head, body.boxed());
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Sending request to the target server: {} {}",
                http_connection_context.method, http_connection_context.url
            ),
        );
        let proxy_response = http_connection_context.send_request(request).await;
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Received response from the target server: {} {}",
                http_connection_context.method, http_connection_context.url
            ),
        );
        self.forward_response(proxy_response, http_connection_context)
            .await
    }

    async fn handle_provision_state_check_request(
        &self,
        logger: &mut ConnectionLogger,
        request: Request<Limited<hyper::body::Incoming>>,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        // check MetaData header exists or not
        if request
            .headers()
            .get(hyper_client::METADATA_HEADER)
            .is_none()
        {
            logger.write(
                LoggerLevel::Warn,
                "No MetaData header found in the request.".to_string(),
            );
            return Ok(Self::closed_response(StatusCode::BAD_REQUEST));
        }
        // Get the query time_tick
        let query_time_tick = match request.headers().get(constants::TIME_TICK_HEADER) {
            Some(time_tick) => time_tick.to_str().unwrap_or("0"),
            None => {
                logger.write(
                    LoggerLevel::Warn,
                    format!(
                        "No '{}' header found in the request, use '0'.",
                        constants::TIME_TICK_HEADER
                    ),
                );
                "0"
            }
        };
        let query_time_tick = match query_time_tick.parse::<i128>() {
            Ok(time_tick) => time_tick,
            Err(e) => {
                logger.write(
                    LoggerLevel::Warn,
                    format!("Failed to parse time_tick header: {e}"),
                );
                0
            }
        };

        let provision_state = provision::get_provision_state_internal(
            self.provision_shared_state.clone(),
            self.agent_status_shared_state.clone(),
            self.key_keeper_shared_state.clone(),
        )
        .await;

        // report as provision finished state
        // true only if the finished_time_tick is greater than or equal to the query_time_tick or
        //      the secure channel is latched already and finished_time_tick is greater than 0
        let report_provision_finished = provision_state.finished_time_tick >= query_time_tick
            || (provision_state.is_secure_channel_latched()
                && provision_state.finished_time_tick > 0);

        let find_notify_header = request.headers().get(constants::NOTIFY_HEADER).is_some();
        if find_notify_header && !report_provision_finished {
            logger.write(
                LoggerLevel::Warn,
                "Provision is not finished yet, notify key_keeper to pull the status.".to_string(),
            );
            if let Err(e) = self.key_keeper_shared_state.notify().await {
                logger.write(
                    LoggerLevel::Warn,
                    format!("Failed to notify key_keeper: {e}"),
                );
            }
        }

        let provision_state = provision::provision_query::ProvisionState::new(
            report_provision_finished,
            provision_state.error_message,
        );
        match serde_json::to_string(&provision_state) {
            Ok(json) => {
                logger.write(LoggerLevel::Info, format!("Provision state: {json}"));
                let mut response = Response::new(hyper_client::full_body(json.as_bytes().to_vec()));
                response.headers_mut().insert(
                    hyper::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );
                Ok(response)
            }
            Err(e) => {
                let error = format!("Failed to get provision state: {e}");
                logger.write(LoggerLevel::Warn, error.to_string());

                // return an error response and close the connection
                Ok(Self::closed_response_with_body(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error,
                ))
            }
        }
    }

    /// Handle a status request.
    /// This function handles a status request by fetching the current status of the proxy agent service and returning it as a JSON response.
    async fn handle_status_request(
        &self,
        logger: &mut ConnectionLogger,
        request: Request<Limited<hyper::body::Incoming>>,
        claims: Option<&Claims>,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        // check MetaData header exists or not
        if request
            .headers()
            .get(hyper_client::METADATA_HEADER)
            .is_none()
        {
            logger.write(
                LoggerLevel::Warn,
                "No MetaData header found in the request.".to_string(),
            );
            return Ok(Self::closed_response(StatusCode::BAD_REQUEST));
        }

        // Restrict status access to elevated callers only. The Metadata header is
        // user-controlled and cannot be used as an authorization signal.

        match claims {
            Some(claims) if claims.runAsElevated => {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Allowing {} request from elevated caller: {}",
                        proxy_agent_shared::proxy_agent_aggregate_status::STATUS_URL_PATH,
                        misc_helpers::path_to_string(&claims.processFullPath)
                    ),
                );
            }
            _ => {
                // If claims is None or runAsElevated is false
                logger.write(
                    LoggerLevel::Warn,
                    format!(
                        "Rejected {} request from unauthenticated caller.",
                        proxy_agent_shared::proxy_agent_aggregate_status::STATUS_URL_PATH
                    ),
                );
                return Ok(Self::closed_response(StatusCode::FORBIDDEN));
            }
        }

        let status = proxy_agent_status::ProxyAgentStatusTask::get_proxy_agent_aggregate_status(
            &self.agent_status_shared_state,
            &self.key_keeper_shared_state,
            &self.connection_summary_shared_state,
        )
        .await;
        match serde_json::to_string(&status) {
            Ok(json) => {
                let mut response = Response::new(hyper_client::full_body(json.as_bytes().to_vec()));
                response.headers_mut().insert(
                    hyper::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json; charset=utf-8"),
                );

                Ok(response)
            }
            Err(e) => {
                let error = format!("Failed to serialize status: {e}");
                logger.write(LoggerLevel::Warn, error.to_string());

                // return an error response and close the connection
                Ok(Self::closed_response_with_body(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    error,
                ))
            }
        }
    }

    async fn forward_response(
        &self,
        proxy_response: Result<Response<Incoming>>,
        mut http_connection_context: HttpConnectionContext,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        let proxy_response = match proxy_response {
            Ok(response) => response,
            Err(e) => {
                let http_status_code = match e {
                    Error::Hyper(HyperErrorType::HostConnection(_)) => StatusCode::BAD_GATEWAY,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                self.log_connection_summary(
                    &mut http_connection_context,
                    http_status_code,
                    false,
                    format!("Failed to send request to host: {e}"),
                )
                .await;
                return Ok(Self::closed_response(http_status_code));
            }
        };

        http_connection_context.log(
            LoggerLevel::Trace,
            "Converting response to the client format.".to_string(),
        );
        let (head, body) = proxy_response.into_parts();
        // Stream the response body directly without buffering
        let mut response = Response::from_parts(head, body.boxed());

        http_connection_context.log(LoggerLevel::Trace, "Adding proxy agent header.".to_string());
        // insert default x-ms-azure-host-authorization header to let the client know it is through proxy agent
        response.headers_mut().insert(
            HeaderName::from_static(hyper_client::AUTHORIZATION_HEADER),
            HeaderValue::from_static("value"),
        );

        self.log_connection_summary(
            &mut http_connection_context,
            response.status(),
            false,
            "".to_string(),
        )
        .await;

        http_connection_context.log(
            LoggerLevel::Trace,
            "Returning response to the client.".to_string(),
        );
        Ok(response)
    }

    async fn log_connection_summary(
        &self,
        http_connection_context: &mut HttpConnectionContext,
        response_status: StatusCode,
        log_authorize_failed: bool,
        mut error_details: String,
    ) {
        http_connection_context.log(
            LoggerLevel::Trace,
            format!("Http connection finished with status code: {response_status}."),
        );
        let elapsed_time = http_connection_context.now.elapsed();
        let claims = match &http_connection_context.tcp_connection_context.claims {
            Some(c) => c.clone(),
            None => {
                let mut claim = Claims::empty();
                // set the client ip and port from connection.client_addr
                claim.clientIp = http_connection_context
                    .tcp_connection_context
                    .client_addr
                    .ip()
                    .to_string();
                claim.clientPort = http_connection_context
                    .tcp_connection_context
                    .client_addr
                    .port();

                claim
            }
        };

        const MAX_ERROR_DETAILS_LEN: usize = 4096; // 4KB
        if error_details.len() > MAX_ERROR_DETAILS_LEN {
            error_details.truncate(MAX_ERROR_DETAILS_LEN);
        }

        http_connection_context.log(
            LoggerLevel::Trace,
            "Starting report connection summary event.".to_string(),
        );
        let summary = ProxySummary {
            id: http_connection_context.id,
            userId: claims.userId,
            userName: claims.userName.clone(),
            userGroups: claims.userGroups.clone(),
            clientIp: claims.clientIp.clone(),
            clientPort: claims.clientPort,
            processFullPath: claims.processFullPath,
            processCmdLine: claims.processCmdLine.clone(),
            runAsElevated: claims.runAsElevated,
            method: http_connection_context.method.to_string(),
            url: http_connection_context.url.to_string(),
            ip: http_connection_context
                .tcp_connection_context
                .get_ip_string(),
            port: http_connection_context
                .tcp_connection_context
                .destination_port,
            addressFamily: http_connection_context
                .tcp_connection_context
                .address_family
                .map_or("IPv4", |family| family.as_str())
                .to_string(),
            responseStatus: response_status.to_string(),
            elapsedTime: elapsed_time.as_millis(),
            errorDetails: error_details,
        };
        http_connection_context.log(
            LoggerLevel::Trace,
            "Starting add connection summary for status reporting.".to_string(),
        );

        if log_authorize_failed {
            if let Err(e) = self
                .connection_summary_shared_state
                .add_one_failed_connection_summary(summary.clone())
                .await
            {
                http_connection_context.log(
                    LoggerLevel::Warn,
                    format!("Failed to add failed connection summary: {e}"),
                );
            }
        } else {
            if let Err(e) = self
                .connection_summary_shared_state
                .add_one_connection_summary(summary.clone())
                .await
            {
                http_connection_context.log(
                    LoggerLevel::Warn,
                    format!("Failed to add connection summary: {e}"),
                );
            }
        }

        http_connection_context.log(
            LoggerLevel::Trace,
            "Finished log_connection_summary.".to_string(),
        );
    }

    // We create some utility functions to make Empty and Full bodies
    // fit our broadened Response body type.
    fn empty_response(status_code: StatusCode) -> Response<BoxBody<Bytes, hyper::Error>> {
        let mut response = Response::new(hyper_client::empty_body());
        *response.status_mut() = status_code;

        response
    }

    fn closed_response(status_code: StatusCode) -> Response<BoxBody<Bytes, hyper::Error>> {
        let mut response = Self::empty_response(status_code);

        // Add the Connection: close header to close the tcp connection
        response
            .headers_mut()
            .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));

        response
    }

    fn closed_response_with_body(
        status_code: StatusCode,
        body: String,
    ) -> Response<BoxBody<Bytes, hyper::Error>> {
        let mut response = Response::new(hyper_client::full_body(body.as_bytes().to_vec()));
        *response.status_mut() = status_code;
        // Add the Connection: close header to close the tcp connection
        response
            .headers_mut()
            .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));

        response
    }

    /// Methods that GPA's HTTP/1.1 forward-proxy will accept and try to route
    /// to a fabric endpoint. Anything else (CONNECT, TRACE, made-up verbs)
    /// is rejected with 405 by `handle_new_http_request` BEFORE any
    /// authorization or upstream lookup happens.
    const ALLOWED_METHODS: &'static [Method] = &[
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::HEAD,
        Method::OPTIONS,
        Method::PATCH,
    ];
    const ALLOW_HEADER_VALUE: &'static str = "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH";

    fn is_method_allowed(method: &Method) -> bool {
        Self::ALLOWED_METHODS.iter().any(|m| m == method)
    }

    /// Build an explicit `405 Method Not Allowed` response with an `Allow`
    /// header listing the supported verbs and a short text body so that
    /// clients (and pen-test harnesses) can see a real HTTP status line
    /// instead of a silent connection close.
    fn method_not_allowed_response() -> Response<BoxBody<Bytes, hyper::Error>> {
        let body = Full::new(Bytes::from_static(b"Method Not Allowed"))
            .map_err(|never| match never {})
            .boxed();
        let mut response = Response::new(body);
        *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
        let headers = response.headers_mut();
        headers.insert(
            hyper::header::ALLOW,
            HeaderValue::from_static(Self::ALLOW_HEADER_VALUE),
        );
        headers.insert(
            hyper::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        headers.insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
        response
    }

    async fn handle_request_with_signature(
        &self,
        mut http_connection_context: HttpConnectionContext,
        request: Request<Limited<Incoming>>,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        let (head, body) = request.into_parts();
        http_connection_context.log(
            LoggerLevel::Trace,
            "Starting to collect the client request body.".to_string(),
        );
        let whole_body = match Self::read_body_bytes(body).await {
            Ok(body) => body,
            Err(error) => {
                http_connection_context.log(
                    LoggerLevel::Warn,
                    format!(
                        "Failed to collect the client request body; aborting request handling: {}",
                        error
                    ),
                );
                return Err(error);
            }
        };
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Received the client request body (len={}) for {} {}",
                whole_body.len(),
                http_connection_context.method,
                http_connection_context.url,
            ),
        );

        // create a new request to the Host endpoint
        let body = Full::new(whole_body.clone())
            .map_err(|never| -> Box<dyn std::error::Error + Send + Sync> { match never {} })
            .boxed();
        let mut proxy_request: Request<super::proxy_connection::RequestBody> =
            Request::from_parts(head.clone(), body);

        // sign the request
        // Add header x-ms-azure-host-authorization
        http_connection_context.log(
            LoggerLevel::Trace,
            "Starting to compute the signature.".to_string(),
        );
        if let (Some(key), Some(key_guid)) = (
            self.key_keeper_shared_state
                .get_current_key_value()
                .await
                .unwrap_or(None),
            self.key_keeper_shared_state
                .get_current_key_guid()
                .await
                .unwrap_or(None),
        ) {
            let input_to_sign = match hyper_client::as_sig_input(head, whole_body) {
                Ok(input) => input,
                Err(e) => {
                    self.log_connection_summary(
                        &mut http_connection_context,
                        StatusCode::BAD_REQUEST,
                        false,
                        format!("Failed to generate input to sign: {e}"),
                    )
                    .await;
                    return Ok(Self::closed_response(StatusCode::BAD_REQUEST));
                }
            };

            match misc_helpers::compute_signature(&key, input_to_sign.as_slice()) {
                Ok(sig) => {
                    let authorization_value = format!(
                        "{} {} {}",
                        hyper_client::AUTHORIZATION_SCHEME,
                        key_guid,
                        sig
                    );
                    proxy_request.headers_mut().insert(
                        HeaderName::from_static(hyper_client::AUTHORIZATION_HEADER),
                        match HeaderValue::from_str(&authorization_value) {
                            Ok(value) => value,
                            Err(e) => {
                                http_connection_context.log(
                                    LoggerLevel::Error,
                                    format!("Failed to add authorization header with error: {e}"),
                                );
                                return Ok(Self::closed_response(StatusCode::BAD_GATEWAY));
                            }
                        },
                    );
                }
                Err(e) => {
                    http_connection_context.log(
                        LoggerLevel::Error,
                        format!("compute_signature failed with error: {e}"),
                    );
                }
            }
        } else {
            http_connection_context.log(
                LoggerLevel::Trace,
                "current key is empty, skip computing the signature.".to_string(),
            );
        }

        // start new request to the Host endpoint
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Forwarding request to the target server: {} {}",
                http_connection_context.method, http_connection_context.url
            ),
        );
        let proxy_response = http_connection_context.send_request(proxy_request).await;
        http_connection_context.log(
            LoggerLevel::Trace,
            format!(
                "Received response from the target server: {} {}",
                http_connection_context.method, http_connection_context.url
            ),
        );
        // forward the response to the client
        self.forward_response(proxy_response, http_connection_context)
            .await
    }

    /// It reads the body in chunks and concatenates them into a single Bytes object
    /// It also yields control to the tokio scheduler to avoid blocking the thread if the body is large
    async fn read_body_bytes<B>(mut body: B) -> Result<Bytes>
    where
        B: hyper::body::Body<Data = Bytes> + Unpin,
        B::Error: std::fmt::Display + Send + Sync + 'static,
    {
        let mut buf = Vec::new();
        while let Some(chunk) = body.frame().await {
            match chunk {
                Ok(chunk) => {
                    if let Ok(data) = chunk.into_data() {
                        Self::reserve_body_buffer(&mut buf, data.len())?;
                        buf.extend_from_slice(&data);
                    }
                }
                Err(e) => {
                    return Err(Error::Hyper(HyperErrorType::ReceiveBody(e.to_string())));
                }
            }
            // yield control to the tokio scheduler to avoid blocking the thread if the body is large
            tokio::task::yield_now().await;
        }
        Ok(Bytes::from(buf))
    }

    fn reserve_body_buffer(buf: &mut Vec<u8>, additional: usize) -> Result<()> {
        buf.try_reserve(additional)
            .map_err(Error::BodyBufferReservation)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(not(windows))]
    #[tokio::test]
    // Exercises real EMFILE in a disposable copy of this test binary, not the parent.
    // The parent checks one classified failure report and a later recovery event; the
    // child verifies that releasing descriptors permits an actual HTTP response again.
    async fn descriptor_exhaustion_is_bounded_and_recovers_in_child_process() {
        const CHILD: &str = "GPA_DESCRIPTOR_EXHAUSTION_CHILD";
        // The marker prevents recursively launching children. Captured streams also keep
        // this fault injection's expected errors separate from the parent test logger.
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "proxy::proxy_server::tests::descriptor_exhaustion_is_bounded_and_recovers_in_child_process", "--nocapture"])
                .env(CHILD, "1").output().unwrap();
            assert!(
                output.status.success(),
                "child stdout: {}\nchild stderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let errors = String::from_utf8_lossy(&output.stderr);
            assert_eq!(
                errors.matches("Failed to accept connection:").count(),
                1,
                "{errors}"
            );
            assert!(errors.contains("class=descriptor_exhaustion"), "{errors}");
            assert!(String::from_utf8_lossy(&output.stdout).contains("Proxy accept recovered"));
            return;
        }
        // Recovery uses Info severity, so explicitly enable it for the parent's stdout check.
        proxy_agent_shared::logger::logger_manager::set_system_logger(
            proxy_agent_shared::logger::LoggerLevel::Info,
            "",
            "",
        );
        // Only this disposable child changes its soft descriptor limit. getrlimit and
        // setrlimit return 0 on success, -1/errno on failure; the hard limit is preserved.
        // No service or parent-process limit is modified.
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) },
            0
        );
        // SAFETY: successful getrlimit initialized limit.
        let mut limit = unsafe { limit.assume_init() };
        limit.rlim_cur = limit.rlim_max.min(256);
        assert!(limit.rlim_cur >= 130, "child needs descriptor headroom");
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) }, 0);

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let state = shared_state::SharedState::start_all();
        let cancellation = CancellationToken::new();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (server, _) =
            super::ProxyServer::new_managed(port, &state, cancellation.clone(), Some(ready_tx));
        let server_task = tokio::spawn(async move { server.start().await });
        ready_rx.await.unwrap().unwrap();
        // Allocate the client socket before exhausting descriptors: connect can then
        // queue a connection while the listener cannot allocate its accepted socket.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        let mut files = Vec::new();
        loop {
            match std::fs::File::open("/dev/null") {
                Ok(file) => files.push(file),
                Err(error) => {
                    assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
                    break;
                }
            }
        }
        let mut peer = socket.connect(([127, 0, 0, 1], port).into()).await.unwrap();
        // At least three accept attempts fit this window, but only the first is logged.
        tokio::time::sleep(Duration::from_millis(350)).await;
        // Free capacity without restarting the listener, challenging retry recovery and
        // subsequent cancellation/join cleanup rather than only testing a restart.
        drop(files);
        peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), peer.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 "));
        cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn admission_summaries_bound_flapping_volume_and_flush_tail() {
        let mut summaries = super::AdmissionRejections::default();
        let first = summaries.record(3080).unwrap();
        assert!(first.contains("port=3080, rejected=1,"));
        for _ in 0..1000 {
            assert!(summaries.record(3080).is_none());
        }
        tokio::time::advance(super::ACCEPT_REPORT_INTERVAL).await;
        assert!(summaries.record(3080).unwrap().contains("rejected=1001,"));
        assert!(summaries.record(3080).is_none());
        let tail = summaries.report(3080, true).unwrap();
        assert!(tail.contains("rejected=1,"));
        assert!(tail.contains("retiring=true"));
        assert!(summaries.report(3080, true).is_none());
    }

    #[tokio::test]
    async fn accepted_queued_request_initializes_after_retirement_signal() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, address) = listener.accept().await.unwrap();
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nMetadata: true\r\nConnection: close\r\n\r\n",
            crate::provision::provision_query::PROVISION_URL_PATH,
        );
        peer.write_all(request.as_bytes()).await.unwrap();
        stream.readable().await.unwrap();
        let state = shared_state::SharedState::start_all();
        let (server, _) =
            super::ProxyServer::new_managed(port, &state, CancellationToken::new(), None);
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let lease = Arc::new(budget.clone().acquire_owned().await.unwrap());
        let mut tasks = JoinSet::new();
        // Deterministically retire before the newly accepted task first polls initialization.
        server.listener_cancellation_token.cancel();
        server
            .handle_new_tcp_connection(stream, address, lease, &mut tasks)
            .await;
        drop(listener);
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), async {
            let ((), read) = tokio::join!(
                super::ProxyServer::drain_connections(&mut tasks, super::CONNECTION_DRAIN_TIMEOUT),
                peer.read_to_end(&mut response),
            );
            read.unwrap();
        })
        .await
        .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200"), "{response:?}");
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test(start_paused = true)]
    // A client sends fewer bytes than Content-Length promises, then stops. Virtual time
    // must reach the inactivity limit, serving must fail, the socket lease must return,
    // and the peer must observe closure instead of an indefinitely pending connection.
    async fn stalled_request_body_closes_socket_and_releases_capacity() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let lease = Arc::new(budget.clone().acquire_owned().await.unwrap());
        let activity = super::Activity::new();
        let stream = super::TrackedIo::new(stream, activity.clone(), Some(lease), false);
        peer.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\nx")
            .await
            .unwrap();
        let service =
            hyper::service::service_fn(|request: hyper::Request<hyper::body::Incoming>| async {
                request.into_body().collect().await.map_err(|e| {
                    crate::common::error::Error::Hyper(
                        proxy_agent_shared::error::HyperErrorType::ReceiveBody(e.to_string()),
                    )
                })?;
                Ok::<_, crate::common::error::Error>(hyper::Response::new(
                    http_body_util::Full::new(hyper::body::Bytes::new()),
                ))
            });
        let started = tokio::time::Instant::now();
        let _error = super::ProxyServer::serve_http_connection(
            stream,
            service,
            CancellationToken::new(),
            activity,
        )
        .await
        .unwrap_err();
        assert_eq!(
            started.elapsed(),
            super::connection_limits::INACTIVITY_TIMEOUT
        );
        assert_eq!(budget.available_permits(), 1);
        let mut remaining = Vec::new();
        peer.read_to_end(&mut remaining).await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    // Incomplete headers must fail on Hyper's async header deadline, not the longer
    // inactivity watchdog. The assertion allows two milliseconds for timer-wheel rounding.
    async fn partial_http_headers_have_an_async_deadline() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        peer.write_all(b"GET / HTTP/1.1\r\nHost:").await.unwrap();
        let service = hyper::service::service_fn(|_| async {
            Ok::<_, crate::common::error::Error>(hyper::Response::new(http_body_util::Full::new(
                hyper::body::Bytes::new(),
            )))
        });
        let started = tokio::time::Instant::now();
        let error = super::ProxyServer::serve_http_connection(
            stream,
            service,
            CancellationToken::new(),
            super::Activity::new(),
        )
        .await
        .unwrap_err();
        assert!(
            error.to_string().contains("header from client timeout"),
            "{error}"
        );
        let elapsed = started.elapsed();
        assert!(elapsed >= super::connection_limits::HEADER_TIMEOUT);
        assert!(elapsed <= super::connection_limits::HEADER_TIMEOUT + Duration::from_millis(2));
    }

    #[tokio::test]
    // Checks first/periodic reports, suppressed-tail accounting, the retry cap, and reset
    // after recovery. Adjusted timestamps model a long streak without a 30-second sleep;
    // this helper test does not execute listener scheduling or a real descriptor failure.
    async fn accept_failures_back_off_summarize_and_recover() {
        let mut failures = super::AcceptFailures::new();
        let error = std::io::Error::from_raw_os_error(24);
        #[cfg(not(windows))]
        assert_eq!(
            super::AcceptFailures::classify(&error),
            "descriptor_exhaustion"
        );
        assert!(failures
            .record(&error, 80)
            .unwrap()
            .contains("suppressed=0"));
        assert_eq!(failures.delay, Duration::from_millis(100));
        for _ in 0..10 {
            assert!(failures.record(&error, 80).is_none());
        }
        assert_eq!(failures.delay, Duration::from_secs(5));
        failures.started = Some(tokio::time::Instant::now() - Duration::from_secs(31));
        failures.last_report = tokio::time::Instant::now() - Duration::from_secs(31);
        let summary = failures.record(&error, 80).unwrap();
        assert!(summary.contains("suppressed=10"));
        assert!(failures.degraded);
        assert!(failures.record(&error, 80).is_none());
        let recovery = failures.recover(80).unwrap();
        assert!(recovery.contains("failures=13"));
        assert!(recovery.contains("suppressed=1"));
        assert!(!failures.degraded);
        assert!(failures.recover(80).is_none());
        assert_eq!(failures.delay, Duration::ZERO);
    }

    #[tokio::test]
    // An already-cancelled token must win over the retry sleep. This is a focused select
    // check, not proof of cancellation during a live listener's pending accept/backoff.
    async fn accept_backoff_is_cancellable() {
        let token = CancellationToken::new();
        let mut failures = super::AcceptFailures::new();
        failures.retry_at = tokio::time::Instant::now() + Duration::from_secs(5);
        token.cancel();
        tokio::time::timeout(Duration::from_millis(100), async {
            tokio::select! {
                _ = token.cancelled() => {},
                _ = tokio::time::sleep_until(failures.retry_at) => panic!("backoff was not cancelled"),
            }
        }).await.unwrap();
    }

    use crate::common::logger;
    use crate::proxy::proxy_server;
    use crate::shared_state;
    use http::Method;
    use http_body_util::BodyExt;
    use proxy_agent_shared::{hyper_client, proxy_agent_aggregate_status};
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tokio::sync::{oneshot, Notify};
    use tokio::task::{JoinHandle, JoinSet};
    use tokio_util::sync::CancellationToken;

    struct TestBody {
        frames: std::collections::VecDeque<
            std::result::Result<hyper::body::Frame<hyper::body::Bytes>, std::io::Error>,
        >,
        upper_hint: Option<u64>,
        forbid_size_hint: bool,
        pending_at_end: bool,
        polls: Arc<std::sync::atomic::AtomicUsize>,
        dropped: Arc<std::sync::atomic::AtomicBool>,
    }

    impl TestBody {
        fn new(frames: Vec<hyper::body::Frame<hyper::body::Bytes>>) -> Self {
            Self {
                frames: frames.into_iter().map(Ok).collect(),
                upper_hint: None,
                forbid_size_hint: false,
                pending_at_end: false,
                polls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                dropped: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }
    }

    impl hyper::body::Body for TestBody {
        type Data = hyper::body::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>>
        {
            let this = self.get_mut();
            this.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if this.frames.is_empty() && this.pending_at_end {
                return std::task::Poll::Pending;
            }
            std::task::Poll::Ready(this.frames.pop_front())
        }

        fn size_hint(&self) -> hyper::body::SizeHint {
            assert!(
                !self.forbid_size_hint,
                "collector must not consult size hints"
            );
            let mut hint = hyper::body::SizeHint::new();
            if let Some(upper) = self.upper_hint {
                hint.set_upper(upper);
            }
            hint
        }
    }

    impl Drop for TestBody {
        fn drop(&mut self) {
            self.dropped
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn read_body_ignores_size_hints() {
        for upper in [None, Some(0), Some(16 * 1024 * 1024), Some(u64::MAX)] {
            for bytes in [b"".as_slice(), b"small".as_slice()] {
                if upper == Some(0) && !bytes.is_empty() {
                    continue;
                }
                let mut body = TestBody::new(vec![hyper::body::Frame::data(
                    hyper::body::Bytes::copy_from_slice(bytes),
                )]);
                body.upper_hint = upper;
                body.forbid_size_hint = true;
                assert_eq!(
                    proxy_server::ProxyServer::read_body_bytes(body)
                        .await
                        .unwrap(),
                    bytes,
                );
            }
        }
    }

    #[tokio::test]
    async fn read_body_empty_does_not_consult_size_hint() {
        let mut body = TestBody::new(Vec::new());
        body.forbid_size_hint = true;
        assert!(proxy_server::ProxyServer::read_body_bytes(body)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn read_body_preserves_binary_frames_and_ignores_trailers() {
        let body = TestBody::new(vec![
            hyper::body::Frame::data(hyper::body::Bytes::from_static(b"\0\xff")),
            hyper::body::Frame::data(hyper::body::Bytes::new()),
            hyper::body::Frame::data(hyper::body::Bytes::from_static(b"\x80last")),
            hyper::body::Frame::trailers(http::HeaderMap::new()),
        ]);
        assert_eq!(
            proxy_server::ProxyServer::read_body_bytes(body)
                .await
                .unwrap(),
            b"\0\xff\x80last".as_slice(),
        );
        let trailers_only =
            TestBody::new(vec![hyper::body::Frame::trailers(http::HeaderMap::new())]);
        assert!(proxy_server::ProxyServer::read_body_bytes(trailers_only)
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn read_body_stops_on_error_and_drops_partial_body() {
        let mut body = TestBody::new(vec![hyper::body::Frame::data(
            hyper::body::Bytes::from_static(b"prefix"),
        )]);
        body.frames
            .push_back(Err(std::io::Error::other("synthetic body failure")));
        body.frames.push_back(Ok(hyper::body::Frame::data(
            hyper::body::Bytes::from_static(b"must not be read"),
        )));
        let polls = body.polls.clone();
        let dropped = body.dropped.clone();
        let error = proxy_server::ProxyServer::read_body_bytes(body)
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            crate::common::error::Error::Hyper(
                proxy_agent_shared::error::HyperErrorType::ReceiveBody(ref message)
            ) if message == "synthetic body failure"
        ));
        assert_eq!(polls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(dropped.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[test]
    fn read_body_reservation_failure_is_an_error() {
        let mut buf = b"prefix".to_vec();
        let capacity = buf.capacity();
        let error =
            proxy_server::ProxyServer::reserve_body_buffer(&mut buf, usize::MAX).unwrap_err();
        let crate::common::error::Error::BodyBufferReservation(ref reservation_error) = error
        else {
            panic!("expected a body buffer reservation error, got {error:?}");
        };
        let source = std::error::Error::source(&error)
            .unwrap()
            .downcast_ref::<std::collections::TryReserveError>()
            .unwrap();
        assert!(std::ptr::eq(source, reservation_error));
        assert_eq!(
            error.to_string(),
            format!("Failed to reserve request body buffer: {reservation_error}")
        );
        assert_eq!(buf, b"prefix");
        assert_eq!(buf.capacity(), capacity);
    }

    #[test]
    fn read_body_reservation_success_preserves_contents() {
        for additional in [0, 1024] {
            let mut buf = b"prefix".to_vec();
            proxy_server::ProxyServer::reserve_body_buffer(&mut buf, additional).unwrap();
            assert_eq!(buf, b"prefix");
            assert!(buf.capacity() >= buf.len() + additional);
        }
    }

    #[tokio::test]
    async fn read_body_preserves_streamed_size_limit() {
        use tower::{Layer, Service};

        let limit = proxy_server::REQUEST_BODY_LOW_LIMIT_SIZE;
        assert_eq!(limit, 102400);
        for sizes in [
            vec![limit],
            vec![limit / 2, limit / 2],
            vec![limit + 1],
            vec![limit, 1],
        ] {
            let total: usize = sizes.iter().sum();
            let frames = sizes
                .into_iter()
                .map(|size| hyper::body::Frame::data(hyper::body::Bytes::from(vec![88; size])))
                .collect();
            let layer = tower_http::limit::RequestBodyLimitLayer::new(limit);
            let mut service = layer.layer(tower::service_fn(|request: hyper::Request<_>| async {
                let bytes = proxy_server::ProxyServer::read_body_bytes(request.into_body()).await?;
                Ok::<_, crate::common::error::Error>(hyper::Response::new(
                    http_body_util::Full::new(bytes),
                ))
            }));
            let result = service
                .call(hyper::Request::new(TestBody::new(frames)))
                .await;
            if total <= limit {
                assert_eq!(
                    result
                        .unwrap()
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes(),
                    vec![88; total],
                );
            } else {
                assert!(matches!(
                    result,
                    Err(crate::common::error::Error::Hyper(
                        proxy_agent_shared::error::HyperErrorType::ReceiveBody(_)
                    ))
                ));
            }
        }
    }

    #[tokio::test]
    async fn read_body_cancellation_releases_pending_body() {
        use std::future::Future;
        use std::sync::atomic::Ordering;
        use std::task::Poll;

        let mut body = TestBody::new(vec![hyper::body::Frame::data(
            hyper::body::Bytes::from_static(b"prefix"),
        )]);
        body.pending_at_end = true;
        let polls = body.polls.clone();
        let dropped = body.dropped.clone();
        let mut collection = Box::pin(proxy_server::ProxyServer::read_body_bytes(body));
        std::future::poll_fn(|cx| {
            assert!(collection.as_mut().poll(cx).is_pending());
            if polls.load(Ordering::SeqCst) >= 2 {
                Poll::Ready(())
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
        .await;
        drop(collection);
        assert!(dropped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn read_body_limit_layer_rejects_oversized_content_length() {
        use tower::Layer;
        use tower::Service;

        let layer = tower_http::limit::RequestBodyLimitLayer::new(
            proxy_server::REQUEST_BODY_LOW_LIMIT_SIZE,
        );
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler_called = called.clone();
        let mut service = layer.layer(tower::service_fn(move |_request| {
            handler_called.store(true, std::sync::atomic::Ordering::SeqCst);
            async {
                Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
                    hyper::body::Bytes::new(),
                )))
            }
        }));
        let request = hyper::Request::builder()
            .header(
                hyper::header::CONTENT_LENGTH,
                proxy_server::REQUEST_BODY_LOW_LIMIT_SIZE + 1,
            )
            .body(http_body_util::Empty::<hyper::body::Bytes>::new())
            .unwrap();
        assert_eq!(
            service.call(request).await.unwrap().status(),
            hyper::StatusCode::PAYLOAD_TOO_LARGE,
        );
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst));
    }

    struct DrainingHttpServer {
        port: u16,
        cancellation_token: CancellationToken,
        request_started: Arc<Notify>,
        release_response: Arc<Notify>,
        listener_closed: oneshot::Receiver<()>,
        runtime: JoinHandle<()>,
    }

    async fn start_draining_http_server(drain_timeout: Duration) -> DrainingHttpServer {
        let cancellation_token = CancellationToken::new();
        let server_cancellation = cancellation_token.clone();
        let request_started = Arc::new(Notify::new());
        let server_request_started = request_started.clone();
        let release_response = Arc::new(Notify::new());
        let server_release_response = release_response.clone();
        let (port_tx, port_rx) = oneshot::channel();
        let (closed_tx, listener_closed) = oneshot::channel();
        let runtime = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                port_tx.send(listener.local_addr().unwrap().port()).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let service = hyper::service::service_fn(
                    move |_request: hyper::Request<hyper::body::Incoming>| {
                        let request_started = server_request_started.clone();
                        let release_response = server_release_response.clone();
                        async move {
                            request_started.notify_one();
                            release_response.notified().await;
                            Ok::<_, crate::common::error::Error>(hyper::Response::new(
                                hyper_client::full_body(b"completed".to_vec()),
                            ))
                        }
                    },
                );
                let connection_cancellation = server_cancellation.clone();
                let mut connection_tasks = JoinSet::new();
                connection_tasks.spawn(async move {
                    proxy_server::ProxyServer::serve_http_connection(
                        stream,
                        service,
                        connection_cancellation,
                        super::Activity::new(),
                    )
                    .await
                    .unwrap();
                });
                server_cancellation.cancelled().await;
                drop(listener);
                closed_tx.send(()).unwrap();
                proxy_server::ProxyServer::drain_connections(&mut connection_tasks, drain_timeout)
                    .await;
            });
        });
        let port = port_rx.await.unwrap();
        DrainingHttpServer {
            port,
            cancellation_token,
            request_started,
            release_response,
            listener_closed,
            runtime,
        }
    }

    fn empty_request() -> hyper::Request<http_body_util::Full<hyper::body::Bytes>> {
        hyper::Request::builder()
            .uri("/")
            .body(http_body_util::Full::new(hyper::body::Bytes::new()))
            .unwrap()
    }

    #[tokio::test]
    async fn retiring_runtime_finishes_in_flight_response_after_closing_listener() {
        let server = start_draining_http_server(proxy_server::CONNECTION_DRAIN_TIMEOUT).await;
        let mut sender =
            hyper_client::build_http_sender("127.0.0.1", server.port, logger::write_warning)
                .await
                .unwrap();
        let request = tokio::spawn(async move {
            let response = sender.send_request(empty_request()).await;
            (sender, response)
        });
        tokio::time::timeout(Duration::from_secs(2), server.request_started.notified())
            .await
            .unwrap();

        server.cancellation_token.cancel();
        server.listener_closed.await.unwrap();
        let _replacement_listener = TcpListener::bind(("127.0.0.1", server.port)).await.unwrap();
        assert!(!request.is_finished());
        assert!(!server.runtime.is_finished());

        server.release_response.notify_one();
        let (mut sender, response) = tokio::time::timeout(Duration::from_secs(2), request)
            .await
            .unwrap()
            .unwrap();
        let response = response.unwrap();
        assert_eq!(hyper::StatusCode::OK, response.status());
        assert_eq!(
            b"completed".as_slice(),
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
        );
        tokio::time::timeout(Duration::from_secs(2), server.runtime)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), sender.send_request(empty_request()))
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn retiring_runtime_aborts_pending_requests_only_after_drain_deadline() {
        assert_eq!(
            Duration::from_secs(30),
            proxy_server::CONNECTION_DRAIN_TIMEOUT
        );
        let drain_timeout = Duration::from_millis(50);
        let server = start_draining_http_server(drain_timeout).await;
        let mut sender =
            hyper_client::build_http_sender("127.0.0.1", server.port, logger::write_warning)
                .await
                .unwrap();
        let request = tokio::spawn(async move { sender.send_request(empty_request()).await });
        tokio::time::timeout(Duration::from_secs(2), server.request_started.notified())
            .await
            .unwrap();

        let started = tokio::time::Instant::now();
        server.cancellation_token.cancel();
        server.listener_closed.await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), server.runtime)
            .await
            .unwrap()
            .unwrap();
        assert!(started.elapsed() >= drain_timeout);
        assert!(tokio::time::timeout(Duration::from_secs(2), request)
            .await
            .unwrap()
            .unwrap()
            .is_err());
    }

    #[tokio::test]
    async fn dedicated_runtime_closes_idle_keep_alive_connection_without_waiting_for_deadline() {
        let reserved = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = reserved.local_addr().unwrap().port();
        drop(reserved);
        let shared_state = shared_state::SharedState::start_all();
        shared_state
            .get_agent_status_shared_state()
            .set_desired_local_port(port)
            .await
            .unwrap();
        let cancellation_token = CancellationToken::new();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (server, _) = proxy_server::ProxyServer::new_managed(
            port,
            &shared_state,
            cancellation_token.clone(),
            Some(ready_tx),
        );
        let runtime = server.start_on_dedicated_runtime().unwrap();
        tokio::time::timeout(Duration::from_secs(2), ready_rx)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let mut sender = hyper_client::build_http_sender("127.0.0.1", port, logger::write_warning)
            .await
            .unwrap();
        let request = hyper::Request::builder()
            .uri(crate::provision::provision_query::PROVISION_URL_PATH)
            .header(hyper_client::METADATA_HEADER, "true")
            .body(http_body_util::Full::new(hyper::body::Bytes::new()))
            .unwrap();
        let response = tokio::time::timeout(Duration::from_secs(2), sender.send_request(request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hyper::StatusCode::OK, response.status());
        response.into_body().collect().await.unwrap();

        cancellation_token.cancel();
        let stopped = tokio::task::spawn_blocking(move || runtime.join().unwrap());
        tokio::time::timeout(Duration::from_secs(2), stopped)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(2), sender.send_request(empty_request()))
                .await
                .unwrap()
                .is_err()
        );
    }

    #[tokio::test]
    async fn dedicated_runtime_stops_on_cancellation() {
        let shared_state = shared_state::SharedState::start_all();
        shared_state.cancel_cancellation_token();
        let proxy_server =
            proxy_server::ProxyServer::new(0, &shared_state, shared_state.get_cancellation_token());

        let runtime_thread = proxy_server.start_on_dedicated_runtime().unwrap();
        tokio::task::spawn_blocking(move || runtime_thread.join().unwrap())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn direct_request_test() {
        // start listener, the port must different from the one used in production code
        let host = "127.0.0.1";
        let port: u16 = 8091;
        let shared_state = shared_state::SharedState::start_all();
        let key_keeper_shared_state = shared_state.get_key_keeper_shared_state();
        let cancellation_token = shared_state.get_cancellation_token();
        let proxy_server =
            proxy_server::ProxyServer::new(port, &shared_state, cancellation_token.clone());

        tokio::spawn({
            let proxy_server = proxy_server.clone();
            async move {
                proxy_server.start().await;
            }
        });

        // give some time to let the listener started
        let sleep_duration = Duration::from_millis(100);
        tokio::time::sleep(sleep_duration).await;

        // test /gpa-aggregated-status endpoint is forbidden for unauthenticated direct callers
        match proxy_agent_aggregate_status::get_proxy_agent_aggregate_status_from_server(host, port)
            .await
        {
            Ok(_) => {
                panic!(
                    "Expected error when calling /gpa-aggregated-status endpoint without authentication"
                );
            }
            Err(e) => {
                assert!(e.to_string().to_ascii_lowercase().contains("forbidden"));
            }
        }

        let endpoint = hyper_client::HostEndpoint::new(host, port, "/");
        let request = hyper_client::build_request(
            Method::GET,
            &endpoint,
            &HashMap::new(),
            None,
            key_keeper_shared_state
                .get_current_key_guid()
                .await
                .unwrap_or(None),
            key_keeper_shared_state
                .get_current_key_value()
                .await
                .unwrap_or(None),
        )
        .unwrap();
        let mut sender = hyper_client::build_http_sender(host, port, logger::write_warning)
            .await
            .unwrap();
        let response = sender.send_request(request).await.unwrap();
        assert_eq!(
            http::StatusCode::MISDIRECTED_REQUEST,
            response.status(),
            "response.status must be MISDIRECTED_REQUEST."
        );

        // verify the connection is closed
        if let Some(v) = response.headers().get("connection") {
            assert_eq!(
                v.to_str().unwrap(),
                "close",
                "response.headers.connection must be close."
            );
        }
        assert!(
            sender.is_closed(),
            "sender must be closed after the request."
        );

        // test with traversal characters
        let endpoint = hyper_client::HostEndpoint::new(host, port, "/test/../");
        let request = hyper_client::build_request(
            Method::GET,
            &endpoint,
            &HashMap::new(),
            None,
            key_keeper_shared_state
                .get_current_key_guid()
                .await
                .unwrap_or(None),
            key_keeper_shared_state
                .get_current_key_value()
                .await
                .unwrap_or(None),
        )
        .unwrap();
        let response = hyper_client::send_request(host, port, request, logger::write_warning)
            .await
            .unwrap();
        assert_eq!(
            http::StatusCode::FORBIDDEN,
            response.status(),
            "response.status must be FORBIDDEN."
        );

        // Match IIS request-filtering behavior for double and deeper
        // percent encoding without recursively decoding the request.
        for path in [
            "/test/%252e%252e/",
            "/test/%25252e%25252e/",
            "/test/%25%32%65%25%32%65/",
        ] {
            let endpoint = hyper_client::HostEndpoint::new(host, port, path);
            let request = hyper_client::build_request(
                Method::GET,
                &endpoint,
                &HashMap::new(),
                None,
                key_keeper_shared_state
                    .get_current_key_guid()
                    .await
                    .unwrap_or(None),
                key_keeper_shared_state
                    .get_current_key_value()
                    .await
                    .unwrap_or(None),
            )
            .unwrap();
            let response = hyper_client::send_request(host, port, request, logger::write_warning)
                .await
                .unwrap();
            assert_eq!(
                http::StatusCode::NOT_FOUND,
                response.status(),
                "nested percent-encoded path {path:?} must return NOT_FOUND"
            );
        }

        // test large request body
        let body = vec![88u8; super::REQUEST_BODY_LOW_LIMIT_SIZE + 1];
        let request = hyper_client::build_request(
            Method::POST,
            &endpoint,
            &HashMap::new(),
            Some(body.as_slice()),
            key_keeper_shared_state
                .get_current_key_guid()
                .await
                .unwrap_or(None),
            key_keeper_shared_state
                .get_current_key_value()
                .await
                .unwrap_or(None),
        )
        .unwrap();
        let response = hyper_client::send_request(host, port, request, logger::write_warning)
            .await
            .unwrap();
        assert_eq!(
            http::StatusCode::PAYLOAD_TOO_LARGE,
            response.status(),
            "response.status must be PAYLOAD_TOO_LARGE."
        );

        // stop the listener
        cancellation_token.cancel();
    }

    #[tokio::test]
    async fn unsupported_methods_return_405() {
        // GPA must reject CONNECT, TRACE, and any unknown verb with an
        // explicit 405 + Allow header rather than silently closing the
        // connection. Regression test for pen-test finding A4.
        // We use std::net + spawn_blocking because this crate doesn't enable
        // tokio's `io-util` feature.
        use std::io::{Read, Write};
        use std::net::TcpStream as StdTcpStream;
        use std::time::Duration as StdDuration;

        let host = "127.0.0.1";
        let port: u16 = 8092; // distinct from other tests
        let shared_state = shared_state::SharedState::start_all();
        let cancellation_token = shared_state.get_cancellation_token();
        let proxy_server =
            proxy_server::ProxyServer::new(port, &shared_state, cancellation_token.clone());

        tokio::spawn({
            let proxy_server = proxy_server.clone();
            async move {
                proxy_server.start().await;
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        async fn first_status_line(host: &'static str, port: u16, raw: &'static str) -> String {
            tokio::task::spawn_blocking(move || {
                let mut stream = StdTcpStream::connect((host, port)).expect("connect");
                stream
                    .set_read_timeout(Some(StdDuration::from_secs(2)))
                    .expect("set_read_timeout");
                stream.write_all(raw.as_bytes()).expect("write");
                let mut buf = [0u8; 256];
                let n = stream.read(&mut buf).unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                text.lines().next().unwrap_or("").to_string()
            })
            .await
            .expect("spawn_blocking")
        }

        for raw in [
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            "TRACE / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "WIDGET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ] {
            let status_line = first_status_line(host, port, raw).await;
            assert!(
                status_line.starts_with("HTTP/1.1 405"),
                "expected 405 status line for raw request {:?}, got {:?}",
                raw,
                status_line
            );
        }

        cancellation_token.cancel();
    }
}
