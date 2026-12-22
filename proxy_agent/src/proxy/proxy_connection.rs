// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! This module contains the connection context struct for the proxy listener, and write proxy processing logs to local file.

use super::connection_limits::{Activity, Lease, RequestBodyObserver, TrackedIo, RESPONSE_TIMEOUT};
use crate::common::config;
use crate::common::error::Error;
use crate::common::result::Result;
use crate::proxy::Claims;
use crate::redirector::{self, AddressFamily, AuditEntry};
use crate::shared_state::proxy_server_wrapper::ProxyServerSharedState;
use crate::shared_state::redirector_wrapper::RedirectorSharedState;
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::Request;
use hyper_util::rt::TokioIo;
use proxy_agent_shared::error::HyperErrorType;
use proxy_agent_shared::hyper_client;
use proxy_agent_shared::logger::{self, logger_manager, LoggerLevel};
use proxy_agent_shared::misc_helpers;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

pub type RequestBody =
    http_body_util::combinators::BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
struct Client {
    sender: http1::SendRequest<RequestBodyObserver<RequestBody>>,
    activity: Activity,
    _driver: DriverGuard,
}

struct DriverGuard(tokio::task::JoinHandle<()>);

impl Drop for DriverGuard {
    fn drop(&mut self) {
        // Tokio abort requests cancellation; the driver's socket-held lease is retained
        // until its future actually drops, not merely until abort returns.
        self.0.abort();
    }
}

impl Client {
    async fn connect(
        host: &str,
        port: u16,
        activity: Activity,
        lease: Lease,
        mut log_fun: impl FnMut(String) + Send + 'static,
    ) -> Result<Self> {
        // TcpStream::connect takes a host/port, returns an owned socket or IO error.
        // Caller bounds this initialization with CONNECT_TIMEOUT and the outer drain deadline.
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|e| Error::Io("Connect to proxy upstream".to_string(), e))?;
        let io = TokioIo::new(TrackedIo::new(stream, activity.clone(), Some(lease), true));
        // Hyper 1.4 HTTP/1 handshake returns sender + driver; the driver MUST be polled.
        // Handshake errors propagate; the guard aborts the driver on context destruction.
        // Reference: locally installed hyper-1.4.1/src/client/conn/http1.rs.
        let (sender, connection) = http1::handshake(io).await.map_err(|e| {
            Error::Hyper(HyperErrorType::Custom(
                "Upstream HTTP handshake failed".to_string(),
                e,
            ))
        })?;
        let driver = tokio::spawn(async move {
            if let Err(e) = connection.await {
                log_fun(format!("Proxy upstream connection failed: {e:?}"));
            }
        });
        Ok(Self {
            sender,
            activity,
            _driver: DriverGuard(driver),
        })
    }

    async fn send_request(
        &mut self,
        req: Request<RequestBody>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        if self.sender.is_closed() {
            return Err(Error::Hyper(HyperErrorType::HostConnection(
                "the connection has been closed".to_string(),
            )));
        }

        let full_url = req.uri().to_string();
        let request = req.map(|body| RequestBodyObserver::new(body, self.activity.clone()));
        // A body EOF is not transport completion: response_expired also resets on
        // successful upstream writes, preserving uploads still draining Hyper buffers.
        let response = tokio::select! {
            response = self.sender.send_request(request) => response,
            _ = self.activity.response_expired(RESPONSE_TIMEOUT) => {
                return Err(Error::Hyper(HyperErrorType::HostConnection(
                    "Upstream response headers timed out after upload inactivity".to_string()
                )));
            }
        };
        response.map_err(|e| {
            Error::Hyper(HyperErrorType::Custom(
                format!("Failed to send request to {full_url}"),
                e,
            ))
        })
    }
}

#[derive(Clone)]
pub struct TcpConnectionContext {
    pub id: u128,
    pub client_addr: SocketAddr,
    pub claims: Option<Claims>,
    pub destination_ip: Option<Ipv4Addr>, // currently, we only support IPv4
    pub destination_port: u16,
    pub address_family: Option<AddressFamily>,
    sender: std::result::Result<Arc<Mutex<Client>>, String>,
    logger: ConnectionLogger,
}

impl TcpConnectionContext {
    pub(super) async fn new(
        id: u128,
        client_addr: SocketAddr,
        redirector_shared_state: RedirectorSharedState,
        proxy_server_shared_state: ProxyServerSharedState,
        activity: Activity,
        lease: Lease,
        #[cfg(windows)] raw_socket_id: usize, // windows only, it is the raw socket id, used to get audit entry from socket stream
    ) -> Self {
        let client_source_ip = client_addr.ip();
        let client_source_port = client_addr.port();
        let mut logger = ConnectionLogger::new(id, 0);

        let (claims, destination_ip, destination_port, address_family, sender) =
            match Self::get_audit_entry(
                &client_addr,
                &redirector_shared_state,
                &mut logger,
                #[cfg(windows)]
                raw_socket_id,
            )
            .await
            {
                Ok(audit_entry) => {
                    let claims = Claims::from_audit_entry(
                        &audit_entry,
                        client_source_ip,
                        client_source_port,
                        Some(&mut logger),
                        proxy_server_shared_state,
                    )
                    .await;

                    let host_ip = audit_entry.destination_ipv4_addr().to_string();
                    let host_port = audit_entry.destination_port_in_host_byte_order();
                    let mut cloned_logger = logger.clone();
                    let log_fun = move |message| cloned_logger.write(LoggerLevel::Warn, message);
                    let sender = match Client::connect(
                        &host_ip, host_port, activity, lease, log_fun,
                    )
                    .await
                    {
                        Ok(client) => {
                            logger.write(
                                LoggerLevel::Trace,
                                "Successfully created http sender".to_string(),
                            );
                            Ok(Arc::new(Mutex::new(client)))
                        }
                        Err(e) => Err(e.to_string()),
                    };

                    (
                        Some(claims),
                        Some(audit_entry.destination_ipv4_addr()),
                        host_port,
                        Some(audit_entry.address_family),
                        sender,
                    )
                }
                Err(e) => {
                    logger.write(
                        LoggerLevel::Warn,
                        "This tcp connection may send to proxy agent tcp listener directly"
                            .to_string(),
                    );
                    (None, None, 0, None, Err(e.to_string()))
                }
            };

        Self {
            id,
            client_addr,
            claims,
            destination_ip,
            destination_port,
            address_family,
            sender,
            logger,
        }
    }

    async fn get_audit_entry(
        client_addr: &SocketAddr,
        redirector_shared_state: &RedirectorSharedState,
        logger: &mut ConnectionLogger,
        #[cfg(windows)] raw_socket_id: usize,
    ) -> Result<AuditEntry> {
        match redirector::lookup_audit(client_addr, redirector_shared_state).await {
            Ok(data) => {
                logger.write(
                    LoggerLevel::Trace,
                    format!("Found audit entry for TCP peer '{client_addr}' successfully"),
                );
                match redirector::remove_audit(client_addr, redirector_shared_state).await {
                    Ok(_) => logger.write(
                        LoggerLevel::Trace,
                        format!("Removed audit entry for TCP peer '{client_addr}' successfully"),
                    ),
                    Err(e) => {
                        logger.write(
                            LoggerLevel::Warn,
                            format!("Failed to remove audit entry: {e}"),
                        );
                        return Err(e);
                    }
                }

                Ok(data)
            }
            Err(e) => {
                let message = format!(
                    "Failed to find audit entry for TCP peer '{client_addr}' with error: {e}"
                );

                #[cfg(not(windows))]
                {
                    Err(Error::FindAuditEntryError(message))
                }

                #[cfg(windows)]
                {
                    logger.write(
                        LoggerLevel::Trace,
                        format!("{message}. Try to get audit entry from socket stream",),
                    );

                    match redirector::get_audit_from_stream_socket(raw_socket_id) {
                        Ok(data) => {
                            logger.write(
                                LoggerLevel::Trace,
                                "Found audit entry from socket stream successfully".to_string(),
                            );
                            Ok(data)
                        }
                        Err(e) => {
                            let message = format!(
                                "{message}. Failed to get audit entry from socket stream with error: {e}"
                            );
                            logger.write(LoggerLevel::Warn, message.to_string());
                            Err(Error::FindAuditEntryError(message))
                        }
                    }
                }
            }
        }
    }

    /// Get the target server ip address in string for logging purpose.
    pub fn get_ip_string(&self) -> String {
        if let Some(ip) = &self.destination_ip {
            return ip.to_string();
        }
        "None".to_string()
    }

    pub fn log(&mut self, logger_level: LoggerLevel, message: String) {
        self.logger.write(logger_level, message)
    }

    async fn send_request(
        &self,
        request: hyper::Request<RequestBody>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        match &self.sender {
            Ok(sender) => sender.lock().await.send_request(request).await,
            Err(e) => Err(Error::Hyper(HyperErrorType::HostConnection(e.clone()))),
        }
    }
}

pub struct HttpConnectionContext {
    pub id: u128,
    pub now: Instant,
    pub method: hyper::Method,
    pub url: hyper::Uri,
    pub tcp_connection_context: TcpConnectionContext,
    pub logger: ConnectionLogger,
    pub stages: Vec<String>,
}

impl HttpConnectionContext {
    pub fn new(
        id: u128,
        method: hyper::Method,
        url: hyper::Uri,
        tcp_connection_context: TcpConnectionContext,
    ) -> Self {
        let logger = ConnectionLogger::new(tcp_connection_context.id, id);
        Self {
            id,
            now: Instant::now(),
            method,
            url,
            tcp_connection_context,
            logger,
            stages: Vec::new(),
        }
    }

    fn add_stage(&mut self, value: String) {
        self.stages.push(format!(
            "[{}] - {} - {} - {}",
            self.id,
            self.now.elapsed().as_millis(),
            misc_helpers::get_date_time_string_with_milliseconds(),
            value
        ));
    }

    pub fn should_skip_sig(&self) -> bool {
        hyper_client::should_skip_sig(&self.method, &self.url)
    }

    /// Pre-canonical defense-in-depth guard. Returns `true` if the request
    /// path contains a pattern commonly used to bypass prefix-based
    /// authorization rules. See [`path_has_traversal`] for the exact set.
    /// This is checked in `handle_new_http_request` before any rule lookup
    /// so suspicious paths short-circuit to 403 without ever reaching the
    /// matcher or the upstream.
    ///
    /// Once the canonical pipeline graduates to enforce mode (M5), the
    /// `PathUnderflow` / slash-collapsing / encoded-dot handling in
    /// `crate::proxy::canonical::path` subsumes this check entirely and
    /// this method can be removed.
    pub fn contains_traversal_characters(&self) -> bool {
        path_has_traversal(self.url.path())
    }

    /// Checks if the request path contains nested percent-encoding, which can be used to bypass
    /// certain security checks. Returns `true` if nested percent-encoding is detected.
    pub fn has_nested_percent_encoding(&self) -> bool {
        path_has_nested_percent_encoding(self.url.path())
    }

    pub fn log(&mut self, logger_level: LoggerLevel, message: String) {
        if config::get_enable_http_proxy_trace() {
            self.add_stage(message.clone());
        }

        self.logger.write(logger_level, message)
    }

    pub fn get_logger_mut_ref(&mut self) -> &mut ConnectionLogger {
        &mut self.logger
    }

    pub async fn send_request(
        &self,
        request: hyper::Request<RequestBody>,
    ) -> Result<hyper::Response<hyper::body::Incoming>> {
        self.tcp_connection_context.send_request(request).await
    }
}

impl Drop for HttpConnectionContext {
    fn drop(&mut self) {
        if !self.stages.is_empty() {
            logger_manager::write_system_log(LoggerLevel::Warn, self.stages.join("\n"));
        }
    }
}

pub struct ConnectionLogger {
    pub tcp_connection_id: u128,
    pub http_connection_id: u128,
    queue: Vec<String>,
}
impl ConnectionLogger {
    pub const CONNECTION_LOGGER_KEY: &'static str = "Connection_Logger";

    pub fn new(tcp_connection_id: u128, http_connection_id: u128) -> Self {
        Self {
            tcp_connection_id,
            http_connection_id,
            queue: Vec::new(),
        }
    }

    pub fn write(&mut self, logger_level: LoggerLevel, message: String) {
        let message = format!(
            "{}[{}] - {}",
            self.http_connection_id, self.tcp_connection_id, message
        );

        // write to system log for connection logger explicitly,
        // as the connection logger only writes to file when the connection is dropped and,
        // connection logger file log does not write to system log implicitly.
        logger_manager::write_system_log(logger_level, message.clone());

        if let Some(log_for_event) = crate::common::config::get_file_log_level_for_events() {
            if log_for_event >= logger_level {
                // write to event
                proxy_agent_shared::telemetry::event_logger::write_event_only(
                    logger_level,
                    message.clone(),
                    "ConnectionLogger",
                    "ProxyAgent",
                );
            }
        }

        if logger_level > logger_manager::get_max_logger_level()
            || config::get_logs_dir() == misc_helpers::empty_path()
        {
            // If the logger level is higher than the max logger level or logs directory is not set, skip logging
            return;
        }

        let mut msg = logger::get_log_header(logger_level);
        msg.push_str(&message);
        self.queue.push(msg);
    }
}

impl Drop for ConnectionLogger {
    fn drop(&mut self) {
        if !self.queue.is_empty() {
            self.queue.push(format!(
                "{}{}[{}] - {}",
                logger::get_log_header(LoggerLevel::Info),
                self.http_connection_id,
                self.tcp_connection_id,
                "------------------------ ConnectionLogger is dropped ------------------------"
            ));
            logger_manager::write_many(
                Some(Self::CONNECTION_LOGGER_KEY.to_string()),
                self.queue.clone(),
            );
        }
    }
}

impl Clone for ConnectionLogger {
    fn clone(&self) -> Self {
        Self {
            tcp_connection_id: self.tcp_connection_id,
            http_connection_id: self.http_connection_id,
            queue: Vec::new(), // Do not clone the queue, as it is used for logging
        }
    }
}

/// Returns `true` if `raw_path` (the path component of a request URI in
/// its on-wire, *not yet percent-decoded* form) contains a pattern that
/// is commonly used to bypass prefix-based authorization rules.
///
/// Caught by this function (rejected with 404 by the caller):
///   * `..` — literal dot-dot anywhere in the path
///   * `%2E%2E`, `%2e%2e`, and mixed-case (`%2E%2e`, `%2e%2E`) — caught
///     after a single percent-decode pass
///   * `.%2e`, `%2E.`, etc. — same single-decode pass collapses them
///     into a literal `..`
///   * `//` — two or more consecutive slashes (multi-slash bypass).
///     Legacy prefix-matching treats `/foo//bar` as a distinct path
///     from `/foo/bar`; reject the raw form so attackers cannot pivot
///     past a privilege whose path string lacks the extra slash.
///
/// INTENTIONALLY NOT rejected here (the canonical pipeline in
/// [`crate::proxy::canonical::path`] handles these and will subsume this
/// guard entirely once it graduates to enforce mode in M5):
///   * single `.` segments — valid in real paths like `/.well-known/*`
///   * `;` matrix parameters — sub-delim that is legal inside a segment
///   * non-ASCII / Unicode-confusable bytes — caught by `reject_non_ascii`
///   * embedded `?` after percent-decode — caught by canonical's EmbQ check
///   * trailing-slash variation — clamped by canonical's normalizer
///
/// Decoding uses `decode_utf8_lossy`: any invalid-UTF-8 percent
/// sequences are replaced by U+FFFD (which does not contain `..`), and
/// truly malformed sequences are passed through unchanged. This keeps
/// the check fail-open for the rare valid non-ASCII path while staying
/// safe for the traversal cases that matter.
fn path_has_traversal(raw_path: &str) -> bool {
    if raw_path.contains("//") {
        return true;
    }
    let decoded = percent_encoding::percent_decode_str(raw_path).decode_utf8_lossy();
    decoded.contains("..")
}

/// Detect nested percent-encoding without changing request handling.
/// Every deeper encoding exposes a valid `%HH` sequence after one decode.
fn path_has_nested_percent_encoding(raw_path: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(raw_path).decode_utf8_lossy();
    contains_percent_encoded_byte(decoded.as_bytes())
}

fn contains_percent_encoded_byte(value: &[u8]) -> bool {
    value.windows(3).any(|window| {
        window[0] == b'%' && window[1].is_ascii_hexdigit() && window[2].is_ascii_hexdigit()
    })
}

#[cfg(test)]
mod tests {
    use super::super::connection_limits::INACTIVITY_TIMEOUT;
    use super::{path_has_nested_percent_encoding, path_has_traversal};

    #[tokio::test(start_paused = true)]
    async fn trailer_upload_starts_final_response_deadline_without_an_eof_poll() {
        use super::*;
        use http_body_util::BodyExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        struct TrailerBody(u8);
        impl hyper::body::Body for TrailerBody {
            type Data = Bytes;
            type Error = Box<dyn std::error::Error + Send + Sync>;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, Self::Error>>>
            {
                let frame = match self.0 {
                    0 => hyper::body::Frame::data(Bytes::from_static(b"x")),
                    1 => {
                        let mut trailers = hyper::HeaderMap::new();
                        trailers.insert("x-test", hyper::header::HeaderValue::from_static("done"));
                        hyper::body::Frame::trailers(trailers)
                    }
                    _ => panic!("Hyper must not poll upload EOF after trailers"),
                };
                self.0 += 1;
                std::task::Poll::Ready(Some(Ok(frame)))
            }
        }
        for informational in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let budget = Arc::new(tokio::sync::Semaphore::new(1));
            let lease = Arc::new(budget.clone().acquire_owned().await.unwrap());
            let mut client = Client::connect(
                "127.0.0.1",
                listener.local_addr().unwrap().port(),
                Activity::new(),
                lease,
                logger_manager::write_warn,
            )
            .await
            .unwrap();
            let (mut peer, _) = listener.accept().await.unwrap();
            let request = Request::builder()
                .method("POST")
                .uri("/")
                .header("Host", "localhost")
                .header("Trailer", "x-test")
                .body(TrailerBody(0).boxed())
                .unwrap();
            let started = tokio::time::Instant::now();
            let error = tokio::select! {
                result = client.send_request(request) => result.unwrap_err(),
                _ = async {
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                    if informational {
                        peer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                } => panic!("Trailer upload did not enforce the 30-second final-response deadline"),
            };
            assert!(
                error.to_string().contains("response headers timed out"),
                "{error}"
            );
            assert_eq!(started.elapsed(), RESPONSE_TIMEOUT);
            drop(client);
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert!(String::from_utf8_lossy(&received).contains("x-test: done"));
            assert_eq!(budget.available_permits(), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_upstream_response_body_drops_driver_socket() {
        use super::*;
        use http_body_util::{BodyExt, Empty};
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let lease = Arc::new(budget.clone().acquire_owned().await.unwrap());
        let mut client = Client::connect(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            Activity::new(),
            lease,
            logger_manager::write_warn,
        )
        .await
        .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nx")
            .await
            .unwrap();
        let request = Request::builder()
            .uri("/")
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| -> Box<dyn std::error::Error + Send + Sync> { match never {} })
                    .boxed(),
            )
            .unwrap();
        let response = client.send_request(request).await.unwrap();
        let started = tokio::time::Instant::now();
        let error = response.into_body().collect().await.unwrap_err();
        assert!(format!("{error:?}").contains("Proxy socket inactivity timeout"));
        assert_eq!(started.elapsed(), INACTIVITY_TIMEOUT);
        assert_eq!(budget.available_permits(), 1);
        drop(client);
    }

    #[tokio::test(start_paused = true)]
    async fn upstream_response_timeout_aborts_driver_and_releases_socket_lease() {
        use super::*;
        use http_body_util::{BodyExt, Empty};
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let lease = Arc::new(budget.clone().acquire_owned().await.unwrap());
        let mut client = Client::connect(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            Activity::new(),
            lease,
            logger_manager::write_warn,
        )
        .await
        .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let request = Request::builder()
            .uri("/")
            .body(
                Empty::<Bytes>::new()
                    .map_err(|never| -> Box<dyn std::error::Error + Send + Sync> { match never {} })
                    .boxed(),
            )
            .unwrap();
        let started = tokio::time::Instant::now();
        let error = client.send_request(request).await.unwrap_err();
        assert!(
            error.to_string().contains("response headers timed out"),
            "{error}"
        );
        assert_eq!(started.elapsed(), RESPONSE_TIMEOUT);
        assert_eq!(budget.available_permits(), 0);
        drop(client);
        let mut data = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            peer.read_to_end(&mut data),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!data.is_empty());
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn early_upstream_response_does_not_wait_for_upload_eof() {
        use super::*;
        use http_body_util::{BodyExt, Full};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let lease = Arc::new(budget.clone().acquire_owned().await.unwrap());
        let mut client = Client::connect(
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            Activity::new(),
            lease,
            logger_manager::write_warn,
        )
        .await
        .unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let server = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(peer),
                    hyper::service::service_fn(|_request| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(
                            Bytes::from_static(b"early"),
                        )))
                    }),
                )
                .await
        });
        struct PendingBody;
        impl hyper::body::Body for PendingBody {
            type Data = Bytes;
            type Error = Box<dyn std::error::Error + Send + Sync>;
            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<std::result::Result<hyper::body::Frame<Bytes>, Self::Error>>>
            {
                std::task::Poll::Pending
            }
        }
        let request = Request::builder()
            .method("POST")
            .uri("/")
            .body(PendingBody.boxed())
            .unwrap();
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.send_request(request),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "early"
        );
        drop(client);
        tokio::time::timeout(std::time::Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(budget.available_permits(), 1);
    }

    #[test]
    fn clean_paths_are_not_traversal() {
        for p in [
            "/",
            "/metadata/instance",
            "/metadata/identity/oauth2/token",
            "/machine/?comp=goalstate",
            "/.well-known/foo",
            "/metadata/instance?api-version=2021-02-01",
        ] {
            assert!(
                !path_has_traversal(p),
                "expected clean path, got traversal: {p:?}"
            );
        }
    }

    #[test]
    fn literal_dot_dot_is_traversal() {
        for p in [
            "/foo/../bar",
            "/metadata/./identity/../identity/oauth2/token",
            "/..",
            "../etc/passwd",
        ] {
            assert!(path_has_traversal(p), "expected traversal: {p:?}");
        }
    }

    #[test]
    fn percent_encoded_dot_dot_is_traversal() {
        // Uppercase, lowercase, and mixed-case percent encodings must all
        // be caught — they all decode to a literal `..` in a single pass.
        for p in [
            "/foo/%2E%2E/bar",
            "/foo/%2e%2e/bar",
            "/foo/%2E%2e/bar",
            "/foo/%2e%2E/bar",
            "/foo/.%2e/bar",
            "/foo/%2E./bar",
            "/metadata/%2E/identity/%2E%2E/identity/oauth2/token",
        ] {
            assert!(
                path_has_traversal(p),
                "expected percent-encoded traversal: {p:?}"
            );
        }
    }

    #[test]
    fn multi_slash_is_traversal() {
        for p in [
            "//metadata/instance",
            "/metadata//instance",
            "/metadata///identity//oauth2//token",
            "//",
        ] {
            assert!(
                path_has_traversal(p),
                "expected multi-slash traversal: {p:?}"
            );
        }
    }

    #[test]
    fn single_dot_and_matrix_params_are_not_traversal_here() {
        // Single `.` segments and matrix params (`;`) are not traversal
        // markers and must pass through this pre-canonical guard. The
        // canonical pipeline applies its own normalization in M5.
        for p in [
            "/metadata/./instance",
            "/metadata/instance;jsessionid=abc",
            "/.well-known/openid-configuration",
        ] {
            assert!(
                !path_has_traversal(p),
                "expected non-traversal (deferred to canonical): {p:?}"
            );
        }
    }

    #[test]
    fn nested_percent_encoding_tests() {
        for p in [
            "/foo/%252e%252e/bar",
            "/foo/%252E%252e/bar",
            "/foo/%25252e%25252e/bar",
            "/foo/%25%32%65%25%32%65/bar",
            "/metadata%252fidentity/oauth2/token",
            "/metadata/%253Fapi-version=2021-02-01",
        ] {
            assert!(
                path_has_nested_percent_encoding(p),
                "expected nested percent encoding to be detected: {p:?}"
            );
        }

        for p in [
            "/metadata/%69nstance",
            "/metadata/value%25done",
            "/metadata/value%252",
            "/metadata/value%25zz",
        ] {
            assert!(
                !path_has_nested_percent_encoding(p),
                "expected unambiguous encoding to be allowed: {p:?}"
            );
        }
    }
}
