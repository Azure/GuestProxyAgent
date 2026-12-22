// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! Bounds proxy socket ownership and tracks progress across both sides of an HTTP/1 connection.
//!
//! Admission is shared across listener runtimes, while activity is shared only by the two
//! sockets belonging to one proxied connection. Body completion and transport progress are
//! tracked separately so a response deadline cannot interrupt an upload still being written.

use crate::common::logger;
use hyper::body::{Body, Frame, SizeHint};
use once_cell::sync::Lazy;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError};
use tokio::time::Instant;

/// Hyper's request-header deadline, including idle waits for the next request headers.
pub(super) const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds connection initialization, including identity lookup and upstream connect/handshake.
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum interval without byte progress on either socket; not a total transfer deadline.
pub(super) const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);
/// Final-response-header wait after producer completion or the latest upstream write.
pub(super) const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on concurrent connection pairs, even when the OS descriptor limit is unlimited.
const MAX_CONNECTIONS: usize = 256;
/// Budget left for listeners, runtimes, control-plane requests, logging, and telemetry.
/// This allocation does not guarantee availability if other descriptor consumers exceed it.
const RESERVED_DESCRIPTORS: u64 = 128;

/// One admission permit shared by the downstream and upstream socket owners.
/// Capacity returns only when the last clone drops, including after driver cancellation.
pub(super) type Lease = Arc<OwnedSemaphorePermit>;

/// Process-wide budget shared by all listeners, including overlapping dedicated runtimes.
/// Both capacity and query failures are cached on first use; restarting is required to
/// resample an updated OS limit. A cached error prevents listener startup explicitly.
pub(super) static CONNECTION_BUDGET: Lazy<Result<Arc<Semaphore>, String>> = Lazy::new(|| {
    let capacity = connection_capacity()?;
    logger::write_information(format!(
        "Proxy connection budget: {capacity}; reserved descriptor headroom={RESERVED_DESCRIPTORS}"
    ));
    Ok(Arc::new(Semaphore::new(capacity)))
});

#[cfg(any(not(windows), test))]
/// Converts a soft descriptor limit into connection pairs after reserving shared headroom.
/// Saturating subtraction avoids underflow; fewer than two remaining descriptors is an
/// error rather than permission to violate the reserve. Unlimited limits hit the fixed cap.
fn capacity_for_limit(limit: u64) -> Result<usize, String> {
    let capacity = limit.saturating_sub(RESERVED_DESCRIPTORS) / 2;
    if capacity == 0 {
        return Err(format!(
            "Descriptor limit {limit} cannot preserve proxy headroom"
        ));
    }
    Ok(capacity.min(MAX_CONNECTIONS as u64) as usize)
}

/// Reads the Unix soft descriptor limit without changing it, or uses the Windows socket cap.
/// Query errors and an unusably small Unix limit propagate to listener startup instead of
/// silently substituting capacity. Winsock does not share the POSIX descriptor table.
fn connection_capacity() -> Result<usize, String> {
    #[cfg(not(windows))]
    {
        let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
        // getrlimit(RLIMIT_NOFILE) returns 0 and initializes descriptor-count limits;
        // -1 leaves errno. Query failure stops listener startup; no limits are changed.
        // Public reference not retrieved; contract checked against local libc bindings.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
            return Err(format!(
                "Failed to query descriptor limit: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: successful getrlimit initialized limit above.
        let limit = unsafe { limit.assume_init() };
        capacity_for_limit(limit.rlim_cur)
    }
    #[cfg(windows)]
    {
        // Winsock sockets do not use the POSIX descriptor table.
        Ok(MAX_CONNECTIONS)
    }
}

/// Explicitly distinguishes admission from an accepted socket already closed for overload.
pub(super) enum Admission {
    /// Capacity is held before creating a task, resolving identity, or opening an upstream.
    Admitted(TcpStream, std::net::SocketAddr, Lease),
    /// No capacity was available; no task, identity lookup, or upstream was created.
    Rejected,
}

/// Waits until `retry_at`, then accepts and immediately admits or closes the socket.
///
/// Waiting for capacity before accept can retain clients whose Linux audit records live
/// in a 200-entry LRU map. Reject overload instead: there is no user-space admission queue.
/// Each overlapping listener can briefly hold one extra downstream socket from reserved
/// headroom. It is closed before returning Rejected, without spawning asynchronous cleanup.
/// Rejected audit records remain in the bounded kernel LRU; kernel backlog bursts can still
/// evict unconsumed records. No late peer-key deletion can affect a reused client tuple.
///
/// The caller retains this future across unrelated select wakeups to preserve retry_at.
/// Dropping it cancels sleep/accept; semaphore closure and accept errors propagate.
pub(super) async fn accept_with_budget(
    listener: &TcpListener,
    budget: Arc<Semaphore>,
    retry_at: Instant,
) -> io::Result<Admission> {
    tokio::time::sleep_until(retry_at).await;
    let (stream, peer) = listener.accept().await?;
    // Tokio 1.43 try_acquire_owned never queues: Ok owns a permit, NoPermits rejects
    // overload, and Closed propagates as an IO error. Local source: sync/semaphore.rs.
    match budget.try_acquire_owned() {
        Ok(permit) => Ok(Admission::Admitted(stream, peer, Arc::new(permit))),
        Err(TryAcquireError::NoPermits) => {
            drop(stream);
            Ok(Admission::Rejected)
        }
        Err(error) => Err(io::Error::other(error)),
    }
}

/// Monotonic timestamps for one connection pair and its current HTTP/1 upload.
/// Every access is protected by `Activity::progress`; no lock is held across an await.
struct Progress {
    /// Latest successful nonzero read or write on either proxy socket.
    last_io: Instant,
    /// Latest nonzero upstream write, which may occur after the body producer finishes.
    last_write: Instant,
    /// Time the current body producer completed, or `None` while its upload is still open.
    /// This does not establish that Hyper's buffered bytes have reached the upstream.
    body_done: Option<Instant>,
}

#[derive(Clone)]
/// Shared progress state for a downstream socket, its upstream socket, and one response wait.
/// Clones refer to the same connection, not independent timers. The response notification
/// assumes HTTP/1 request serialization with at most one final-response waiter at a time.
pub(super) struct Activity {
    /// Short synchronous critical sections keep all progress timestamps consistent.
    progress: Arc<Mutex<Progress>>,
    /// Wakes the response waiter when producer completion makes its deadline eligible.
    /// Byte progress needs no notification: waiters recompute their deadline after waking.
    body_changed: Arc<Notify>,
}

impl Activity {
    /// Starts a connection's inactivity clock now, before either socket transfers bytes.
    /// There is initially no completed upload eligible for a response-header deadline.
    pub(super) fn new() -> Self {
        let now = Instant::now();
        Self {
            progress: Arc::new(Mutex::new(Progress {
                last_io: now,
                last_write: now,
                body_done: None,
            })),
            body_changed: Arc::new(Notify::new()),
        }
    }

    /// Records actual byte progress; readiness, EOF, and zero-byte operations do not qualify.
    /// `upstream_write` also extends response waiting while buffered upload bytes are sent.
    fn record(&self, upstream_write: bool) {
        let mut progress = self.progress.lock().unwrap();
        progress.last_io = Instant::now();
        if upstream_write {
            progress.last_write = progress.last_io;
        }
    }

    /// Completes after `duration` without progress on either socket.
    /// A wakeup rechecks the shared timestamp so intervening traffic extends the wait.
    /// Dropping this future cancels only the watchdog; it does not close either socket.
    pub(super) async fn inactive(&self, duration: Duration) {
        loop {
            let deadline = self.progress.lock().unwrap().last_io + duration;
            tokio::time::sleep_until(deadline).await;
            if Instant::now() >= self.progress.lock().unwrap().last_io + duration {
                return;
            }
        }
    }

    /// Resets producer completion for the next serialized request.
    /// `empty` means the body's end-stream flag is already set, not just a zero size hint.
    /// Such bodies are immediately eligible for response timing without a frame poll.
    pub(super) fn request_started(&self, empty: bool) {
        let mut progress = self.progress.lock().unwrap();
        progress.body_done = empty.then(Instant::now);
    }

    /// Marks terminal data, trailers, EOF, or a body error as producer completion.
    /// Notifying the single waiter also handles completion before it begins awaiting.
    /// Upstream transport writes remain independently tracked after this point.
    fn body_done(&self) {
        self.progress.lock().unwrap().body_done = Some(Instant::now());
        self.body_changed.notify_one();
    }

    /// Completes when final response headers have waited too long after upload progress.
    ///
    /// No response deadline runs while the body producer is open. Once complete, the
    /// deadline is `duration` after the later of completion and the last upstream write.
    /// Upstream reads, including informational responses, do not extend this deadline.
    /// The caller races this future against receipt of final headers and drops it on an
    /// early response; it does not wait for producer completion before accepting a response.
    pub(super) async fn response_expired(&self, duration: Duration) {
        loop {
            let notified = self.body_changed.notified();
            let deadline = {
                let progress = self.progress.lock().unwrap();
                progress
                    .body_done
                    .map(|done| done.max(progress.last_write) + duration)
            };
            if let Some(deadline) = deadline {
                tokio::time::sleep_until(deadline).await;
                let progress = self.progress.lock().unwrap();
                if progress
                    .body_done
                    .is_some_and(|done| Instant::now() >= done.max(progress.last_write) + duration)
                {
                    return;
                }
            } else {
                notified.await;
            }
        }
    }
}

// Field order ensures the socket is dropped before its capacity lease.
/// Adds byte-progress accounting and pending-I/O inactivity errors to an async transport.
/// Returning a timeout through I/O lets Hyper propagate body failure; merely dropping
/// its driver can otherwise make an incomplete incoming body appear to end normally.
pub(super) struct TrackedIo<T> {
    /// Owned transport, deliberately declared before `_lease` so it is destroyed first.
    inner: T,
    /// Keeps this socket charged to admission until actual destruction, not an abort request.
    /// Tests may use `None` for transports that do not consume the process socket budget.
    _lease: Option<Lease>,
    /// Activity shared with the opposite socket and the current request's body observer.
    activity: Activity,
    /// True only on the upstream leg, whose writes also extend response-header waiting.
    upstream: bool,
    /// Reusable pinned Tokio sleep for pending reads/writes; construction requires a runtime
    /// with time enabled. Its deadline is refreshed from shared progress when polled.
    idle_timer: Pin<Box<tokio::time::Sleep>>,
}

impl<T> TrackedIo<T> {
    /// Wraps an owned transport without starting a background task.
    /// Both legs must receive clones of the same activity and lease; `upstream` selects
    /// whether writes represent outgoing upload progress. Requires Tokio's timer context.
    pub(super) fn new(inner: T, activity: Activity, lease: Option<Lease>, upstream: bool) -> Self {
        Self {
            inner,
            _lease: lease,
            activity,
            upstream,
            idle_timer: Box::pin(tokio::time::sleep(INACTIVITY_TIMEOUT)),
        }
    }

    /// Registers the timer waker and yields a timeout only after shared inactivity expires.
    /// Called only when the underlying operation is pending, so immediately available
    /// progress is processed first. This does not impose a deadline on flush or shutdown.
    fn poll_idle_error(&mut self, cx: &mut Context<'_>) -> Poll<io::Error> {
        let deadline = self.activity.progress.lock().unwrap().last_io + INACTIVITY_TIMEOUT;
        self.poll_idle_deadline(cx, deadline)
    }

    /// Confirms expiry against shared progress after polling the timer: the other socket
    /// may have advanced the deadline since the caller took its initial snapshot.
    fn poll_idle_deadline(
        &mut self,
        cx: &mut Context<'_>,
        mut deadline: Instant,
    ) -> Poll<io::Error> {
        loop {
            self.idle_timer.as_mut().reset(deadline);
            if self.idle_timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let progress = self.activity.progress.lock().unwrap();
            deadline = progress.last_io + INACTIVITY_TIMEOUT;
            // Hold the guard through the expiry decision, not just its timestamp read.
            // Progress recorded after this protected check follows the timeout decision.
            if Instant::now() >= deadline {
                break;
            }
        }
        Poll::Ready(io::Error::new(
            io::ErrorKind::TimedOut,
            "Proxy socket inactivity timeout",
        ))
    }

    /// Applies identical progress and inactivity accounting to scalar and vectored writes.
    /// Zero, Pending, and original errors do not claim byte progress.
    fn track_write(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.activity.record(self.upstream);
        }
        if result.is_pending() {
            if let Poll::Ready(error) = self.poll_idle_error(cx) {
                return Poll::Ready(Err(error));
            }
        }
        result
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TrackedIo<T> {
    /// Delegates reading and records only newly appended bytes, preserving transport errors.
    /// EOF does not reset activity; a pending read can become an explicit inactivity error.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        // Tokio poll_read appends bytes to ReadBuf; Pending registers cx, errors propagate.
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.record(false);
        }
        if result.is_pending() {
            if let Poll::Ready(error) = self.poll_idle_error(cx) {
                return Poll::Ready(Err(error));
            }
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TrackedIo<T> {
    /// Delegates writing and records nonzero bytes, additionally tracking upstream uploads.
    /// A blocked write is timed against shared activity; successful writes and original
    /// errors are returned unchanged rather than replaced by the inactivity timer.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Tokio poll_write returns bytes written, Pending, or an IO error; only bytes reset timers.
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.track_write(cx, result)
    }

    /// Forwards Tokio's capability flag: true permits scatter/gather without flattening.
    /// AsyncWrite::is_write_vectored returns a bool, not an IO result.
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    /// Delegates partial vectored writes without copying or changing byte-count semantics.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // Tokio 1.43 AsyncWrite takes borrowed slices and returns bytes written, Pending,
        // or an IO error; no buffer is retained. Only successful nonzero bytes reset clocks.
        // Reference: locally installed tokio-1.43.1/src/io/async_write.rs.
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.track_write(cx, result)
    }
    /// Delegates flushing without recording bytes or adding a separate flush deadline.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    /// Delegates transport shutdown; this neither releases the lease nor adds a timeout.
    /// The lease is released by destruction of this wrapper after its transport drops.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Observes producer completion without buffering or changing HTTP body frames.
/// Completion enables response timing but does not mean buffered upload writes are finished.
pub(super) struct RequestBodyObserver<B> {
    /// Original body, retaining its data, trailers, errors, and framing hints.
    inner: B,
    /// Connection activity whose current upload completion this wrapper updates.
    activity: Activity,
}

impl<B: Body> RequestBodyObserver<B> {
    /// Begins observing a new request, recognizing an already-empty body immediately.
    /// Callers serialize requests so this reset cannot overwrite another active upload.
    pub(super) fn new(inner: B, activity: Activity) -> Self {
        activity.request_started(inner.is_end_stream());
        Self { inner, activity }
    }
}

impl<B: Body + Unpin> Body for RequestBodyObserver<B> {
    type Data = B::Data;
    type Error = B::Error;
    /// Forwards each frame unchanged and marks all terminal outcomes, including trailers.
    /// `is_end_stream` catches a final data frame without requiring a later EOF poll.
    /// Errors still reach Hyper; marking completion does not turn them into success.
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let result = Pin::new(&mut self.inner).poll_frame(cx);
        // Hyper's HTTP/1 dispatcher consumes trailers without another EOF poll.
        if matches!(result, Poll::Ready(None | Some(Err(_))))
            || matches!(&result, Poll::Ready(Some(Ok(frame))) if frame.is_trailers())
            || self.inner.is_end_stream()
        {
            self.activity.body_done();
        }
        result
    }
    /// Preserves the underlying body's end-stream contract rather than inferring it from
    /// response timing, since producer-completion observation and framing are distinct.
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    /// Preserves framing/allocation hints; a zero hint alone does not establish completion.
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::{BodyExt, Full};
    use hyper::body::Bytes;
    use tokio::io::AsyncWriteExt;

    #[tokio::test(start_paused = true)]
    async fn opposite_leg_progress_rearms_an_already_ready_idle_timer() {
        let activity = Activity::new();
        let (reader, writer) = tokio::io::duplex(16);
        let mut downstream = TrackedIo::new(reader, activity.clone(), None, false);
        let mut upstream = TrackedIo::new(writer, activity.clone(), None, true);
        let stale_deadline = activity.progress.lock().unwrap().last_io + INACTIVITY_TIMEOUT;
        tokio::time::advance(INACTIVITY_TIMEOUT).await;
        upstream.write_all(b"x").await.unwrap();

        // Inject opposite-leg progress between the deadline snapshot and its timer poll.
        let result = std::future::poll_fn(|cx| {
            Poll::Ready(downstream.poll_idle_deadline(cx, stale_deadline))
        })
        .await;
        assert!(result.is_pending());
        let error = std::future::poll_fn(|cx| downstream.poll_idle_error(cx)).await;
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(Instant::now(), stale_deadline + INACTIVITY_TIMEOUT);
    }

    struct VectoredWriter {
        supported: bool,
        result: Poll<Result<usize, io::ErrorKind>>,
        received: Vec<Vec<u8>>,
    }

    impl AsyncWrite for VectoredWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            panic!("vectored writes must not be flattened into scalar writes")
        }

        fn is_write_vectored(&self) -> bool {
            self.supported
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> Poll<io::Result<usize>> {
            self.received = bufs.iter().map(|buf| buf.to_vec()).collect();
            self.result.map(|result| result.map_err(io::Error::from))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn vectored_writes_preserve_results_capability_and_progress() {
        for supported in [true, false] {
            for upstream in [true, false] {
                for scripted in [
                    Poll::Ready(Ok(2)),
                    Poll::Ready(Ok(0)),
                    Poll::Ready(Err(io::ErrorKind::PermissionDenied)),
                    Poll::Pending,
                ] {
                    let activity = Activity::new();
                    let before = activity.progress.lock().unwrap().last_io;
                    let mut io = TrackedIo::new(
                        VectoredWriter {
                            supported,
                            result: scripted,
                            received: Vec::new(),
                        },
                        activity.clone(),
                        None,
                        upstream,
                    );
                    assert_eq!(io.is_write_vectored(), supported);
                    tokio::time::advance(Duration::from_millis(1)).await;
                    let bufs = [io::IoSlice::new(b"abc"), io::IoSlice::new(b"def")];
                    let result = std::future::poll_fn(|cx| {
                        Poll::Ready(Pin::new(&mut io).poll_write_vectored(cx, &bufs))
                    })
                    .await;
                    assert_eq!(
                        result.map(|value| value.map_err(|error| error.kind())),
                        scripted
                    );
                    assert_eq!(io.inner.received, vec![b"abc".to_vec(), b"def".to_vec()]);
                    {
                        let progress = activity.progress.lock().unwrap();
                        let wrote_bytes = matches!(scripted, Poll::Ready(Ok(n)) if n > 0);
                        assert_eq!(
                            progress.last_io,
                            if wrote_bytes { Instant::now() } else { before }
                        );
                        assert_eq!(
                            progress.last_write,
                            if wrote_bytes && upstream {
                                Instant::now()
                            } else {
                                before
                            }
                        );
                    }
                    if scripted.is_pending() {
                        let error = std::future::poll_fn(|cx| {
                            Pin::new(&mut io).poll_write_vectored(cx, &bufs)
                        })
                        .await
                        .unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
                    }
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    /// Repeatedly polls the same admission future before its retry deadline, proving
    /// unrelated wakeups neither reserve capacity early nor restart the original delay.
    async fn retry_deadline_survives_repeated_select_wakeups() {
        let budget = Arc::new(Semaphore::new(1));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let retry_at = Instant::now() + Duration::from_secs(5);
        let mut pending = Box::pin(accept_with_budget(&listener, budget.clone(), retry_at));
        for _ in 0..4 {
            assert!(tokio::time::timeout(Duration::from_secs(1), &mut pending)
                .await
                .is_err());
            assert_eq!(budget.available_permits(), 1);
        }
        let Admission::Admitted(_stream, _, _lease) = pending.await.unwrap() else {
            panic!("available capacity must admit the connection");
        };
        assert!(Instant::now() >= retry_at);
        assert_eq!(budget.available_permits(), 0);
    }

    #[test]
    /// Checks the two-descriptor boundary, insufficient headroom, and large-limit capping
    /// without changing any process limits or exhausting the shared test environment.
    fn budget_preserves_headroom_and_caps_capacity() {
        assert!(capacity_for_limit(128).is_err());
        assert!(capacity_for_limit(129).is_err());
        assert_eq!(capacity_for_limit(130).unwrap(), 1);
        assert_eq!(capacity_for_limit(1024).unwrap(), MAX_CONNECTIONS);
        assert_eq!(capacity_for_limit(u64::MAX).unwrap(), MAX_CONNECTIONS);
    }

    #[tokio::test]
    /// An idle overlapping listener must not reserve capacity needed by the active port.
    /// Once admitted, the active socket retains capacity until actual destruction.
    async fn idle_listener_does_not_reserve_and_socket_owns_capacity() {
        let budget = Arc::new(Semaphore::new(1));
        let idle = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let active = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut idle_accept = Box::pin(accept_with_budget(&idle, budget.clone(), Instant::now()));
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut idle_accept)
                .await
                .is_err()
        );
        assert_eq!(budget.available_permits(), 1);
        let peer = TcpStream::connect(active.local_addr().unwrap())
            .await
            .unwrap();
        let accepted = accept_with_budget(&active, budget.clone(), Instant::now());
        let admitted = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(2), accepted) => result.unwrap().unwrap(),
            _ = &mut idle_accept => panic!("idle listener accepted without a client"),
        };
        let Admission::Admitted(stream, _, lease) = admitted else {
            panic!("an idle listener must not force overload on the active port");
        };
        drop(idle_accept);
        let io = TrackedIo::new(stream, Activity::new(), Some(lease.clone()), false);
        drop(lease);
        assert_eq!(budget.available_permits(), 0);
        drop(io);
        assert_eq!(budget.available_permits(), 1);
        drop(peer);
    }

    #[tokio::test]
    /// Cancels an incoming-connection wait while capacity is held elsewhere.
    async fn pending_accept_cancels_without_consuming_capacity() {
        let budget = Arc::new(Semaphore::new(1));
        let held = budget.clone().acquire_owned().await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pending = accept_with_budget(&listener, budget.clone(), Instant::now());
        assert!(tokio::time::timeout(Duration::from_millis(10), pending)
            .await
            .is_err());
        drop(held);
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn overload_is_rejected_without_waiting_and_admission_resumes() {
        use tokio::io::AsyncReadExt;
        let budget = Arc::new(Semaphore::new(1));
        let held = budget.clone().acquire_owned().await.unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        // More clients than Linux's audit-map capacity must not wait on admission and
        // later be accepted with possibly evicted records. This is not a kernel-map test.
        for _ in 0..201 {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let admission = tokio::time::timeout(
                Duration::from_secs(1),
                accept_with_budget(&listener, budget.clone(), Instant::now()),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(matches!(admission, Admission::Rejected));
            assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(budget.available_permits(), 0);
        }
        drop(held);
        let _peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let Admission::Admitted(stream, _, lease) =
            accept_with_budget(&listener, budget.clone(), Instant::now())
                .await
                .unwrap()
        else {
            panic!("admission must resume after capacity is released");
        };
        assert_eq!(budget.available_permits(), 0);
        drop(stream);
        drop(lease);
        assert_eq!(budget.available_permits(), 1);

        budget.close();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert!(accept_with_budget(&listener, budget, Instant::now())
            .await
            .is_err());
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    /// Writes for longer than the scaled inactivity interval without timing out, then
    /// stops progress and checks the same watchdog completes after the quiet interval.
    async fn progress_preserves_long_transfer_then_stall_expires() {
        let activity = Activity::new();
        let (writer, _reader) = tokio::io::duplex(128);
        let mut io = TrackedIo::new(writer, activity.clone(), None, false);
        let watchdog = activity.inactive(Duration::from_millis(80));
        tokio::pin!(watchdog);
        for _ in 0..6 {
            tokio::select! {
                _ = &mut watchdog => panic!("progressing stream timed out"),
                _ = tokio::time::sleep(Duration::from_millis(20)) => {},
            }
            io.write_all(b"x").await.unwrap();
        }
        tokio::time::timeout(Duration::from_millis(200), watchdog)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    /// Keeps response timing disabled during an open body, then continues real transport
    /// writes after producer completion to verify buffered uploads extend the deadline.
    async fn response_deadline_waits_for_body_and_continuing_transport_writes() {
        let activity = Activity::new();
        activity.request_started(false);
        let response_deadline = activity.response_expired(Duration::from_millis(80));
        tokio::pin!(response_deadline);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut response_deadline)
                .await
                .is_err()
        );
        activity.body_done();
        let (writer, _reader) = tokio::io::duplex(128);
        let mut upstream = TrackedIo::new(writer, activity.clone(), None, true);
        for _ in 0..6 {
            upstream.write_all(b"x").await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(20), &mut response_deadline)
                    .await
                    .is_err()
            );
        }
        tokio::time::timeout(Duration::from_millis(200), response_deadline)
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    /// Covers initially empty and final-data bodies whose completion must be recognized
    /// without an additional EOF poll before the response-header deadline can expire.
    async fn upload_body_signals_empty_and_final_data_without_extra_eof_poll() {
        for bytes in [Bytes::new(), Bytes::from_static(b"body")] {
            let activity = Activity::new();
            let mut body = RequestBodyObserver::new(Full::new(bytes.clone()), activity.clone());
            assert_eq!(
                activity.progress.lock().unwrap().body_done.is_some(),
                bytes.is_empty()
            );
            if !bytes.is_empty() {
                assert!(body.frame().await.unwrap().is_ok());
                assert!(activity.progress.lock().unwrap().body_done.is_some());
            }
            tokio::time::timeout(
                Duration::from_millis(100),
                activity.response_expired(Duration::from_millis(5)),
            )
            .await
            .unwrap();
        }
    }
}
