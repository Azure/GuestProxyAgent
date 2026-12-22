// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! This module contains the logic to interact with the proxy server.
//! The proxy server is used to store the users information.
//!
//! Example
//! ```rust
//! use proxy_agent::shared_state::proxy_server_wrapper::ProxyServerSharedState;
//! use proxy_agent::proxy::User;
//!
//! let proxy_server_shared_state = ProxyServerSharedState::start_new();
//! let user = User::new(1, "user1".to_string());
//! proxy_server_shared_state.add_user(user).await.unwrap();
//! let user = proxy_server_shared_state.get_user(1).await.unwrap().unwrap();
//! assert_eq!(user.user_name, "user1");
//! ```

use crate::common::error::Error;
use crate::common::logger;
use crate::common::result::Result;
use crate::proxy::User;
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, Semaphore};

const USER_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
/// Counts queued and executing blocking lookups across every listener runtime.
/// Stuck native lookups keep their slots: timing out a caller must not submit more work.
static USER_LOOKUP_BUDGET: Lazy<Arc<Semaphore>> = Lazy::new(|| Arc::new(Semaphore::new(8)));

struct CachedUser {
    user: User,
    cached_at: Instant,
}

enum ProxyServerAction {
    AddUser {
        user: User,
        response: oneshot::Sender<()>,
    },
    GetUser {
        user_id: u64,
        response: oneshot::Sender<Option<User>>,
    },
    #[cfg(test)]
    GetUsersCount {
        response: oneshot::Sender<usize>,
    },
    ClearUsers {
        response: oneshot::Sender<()>,
    },
}

#[derive(Clone, Debug)]
pub struct ProxyServerSharedState {
    sender: mpsc::Sender<ProxyServerAction>,
    /// Service runtime owning the cache, not a retiring listener's dedicated runtime.
    lookup_runtime: Handle,
}

impl ProxyServerSharedState {
    pub fn start_new() -> Self {
        Self::start_new_with_cache_ttl(USER_CACHE_TTL)
    }

    fn start_new_with_cache_ttl(cache_ttl: Duration) -> Self {
        let (tx, mut rx) = mpsc::channel(100);
        tokio::spawn(async move {
            let mut users: HashMap<u64, CachedUser> = HashMap::new();
            while let Some(action) = rx.recv().await {
                match action {
                    ProxyServerAction::AddUser { user, response } => {
                        let id = user.logon_id;
                        users.insert(
                            id,
                            CachedUser {
                                user,
                                cached_at: Instant::now(),
                            },
                        );
                        if response.send(()).is_err() {
                            logger::write_warning(format!("Failed to send response to ProxyServerAction::AddUser with id '{id}'"));
                        }
                    }
                    ProxyServerAction::GetUser { user_id, response } => {
                        // only return the user if it is still valid (not expired)
                        let user = users
                            .get(&user_id)
                            .filter(|cached_user| cached_user.cached_at.elapsed() < cache_ttl)
                            .map(|cached_user| cached_user.user.clone());
                        if user.is_none() {
                            users.remove(&user_id);
                        }
                        if response.send(user).is_err() {
                            logger::write_warning(format!("Failed to send response to ProxyServerAction::GetUser with id '{user_id}'"));
                        }
                    }
                    #[cfg(test)]
                    ProxyServerAction::GetUsersCount { response } => {
                        if response.send(users.len()).is_err() {
                            logger::write_warning(
                                "Failed to send response to ProxyServerAction::GetUsersCount"
                                    .to_string(),
                            );
                        }
                    }
                    ProxyServerAction::ClearUsers { response } => {
                        users.clear();
                        if response.send(()).is_err() {
                            logger::write_warning(
                                "Failed to send response to ProxyServerAction::ClearUsers"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
        });
        // Handle::current captures this actor's runtime; like tokio::spawn above, it
        // requires a runtime context and panics if called outside one.
        ProxyServerSharedState {
            sender: tx,
            lookup_runtime: Handle::current(),
        }
    }

    /// Resolves a cache miss outside async workers. The caller retains socket ownership
    /// and its deadline; this closure receives only the ID and a blocking-work slot.
    pub(crate) async fn lookup_user(&self, user_id: u64) -> Result<User> {
        Self::run_user_lookup(
            &self.lookup_runtime,
            USER_LOOKUP_BUDGET.clone(),
            move || User::from_logon_id(user_id),
        )
        .await
    }

    /// Bounds blocking submissions and keeps capacity until native work actually returns.
    /// The service runtime can still wait indefinitely at shutdown for a stuck lookup;
    /// placing these jobs on listener runtimes would also prevent listener retirement.
    async fn run_user_lookup<F>(runtime: &Handle, budget: Arc<Semaphore>, lookup: F) -> Result<User>
    where
        F: FnOnce() -> Result<User> + Send + 'static,
    {
        // Tokio 1.43 acquire_owned waits for one slot; dropping the await removes its
        // waiter/queue position; a closed semaphore returns Err. Local source: sync/semaphore.rs.
        let permit = budget.acquire_owned().await.map_err(|error| {
            Error::Io(
                "Reserve user lookup worker".to_string(),
                std::io::Error::other(error),
            )
        })?;
        // Handle::spawn_blocking submits on the SERVICE runtime and returns a JoinHandle.
        // Started work cannot be aborted; the closure, not its async caller, owns the slot.
        // Await propagates native lookup errors and maps task panic/cancellation explicitly.
        // Local references: tokio-1.43.1/src/{runtime/handle.rs,task/blocking.rs}.
        runtime
            .spawn_blocking(move || {
                let _permit = permit;
                lookup()
            })
            .await
            .map_err(|error| {
                Error::Io(
                    "Join user lookup worker".to_string(),
                    std::io::Error::other(error),
                )
            })?
    }

    pub async fn add_user(&self, user: User) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ProxyServerAction::AddUser { user, response: tx })
            .await
            .map_err(|e| {
                Error::SendError("ProxyServerAction::AddUser".to_string(), e.to_string())
            })?;
        rx.await
            .map_err(|e| Error::RecvError("ProxyServerAction::AddUser".to_string(), e))
    }

    pub async fn get_user(&self, user_id: u64) -> Result<Option<User>> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ProxyServerAction::GetUser {
                user_id,
                response: tx,
            })
            .await
            .map_err(|e| {
                Error::SendError("ProxyServerAction::GetUser".to_string(), e.to_string())
            })?;
        rx.await
            .map_err(|e| Error::RecvError("ProxyServerAction::GetUser".to_string(), e))
    }

    #[cfg(test)]
    pub async fn get_users_count(&self) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ProxyServerAction::GetUsersCount { response: tx })
            .await
            .map_err(|e| {
                Error::SendError(
                    "ProxyServerAction::GetUsersCount".to_string(),
                    e.to_string(),
                )
            })?;
        rx.await
            .map_err(|e| Error::RecvError("ProxyServerAction::GetUsersCount".to_string(), e))
    }

    pub async fn clear_users(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.sender
            .send(ProxyServerAction::ClearUsers { response: tx })
            .await
            .map_err(|e| {
                Error::SendError("ProxyServerAction::ClearUsers".to_string(), e.to_string())
            })?;
        rx.await
            .map_err(|e| Error::RecvError("ProxyServerAction::ClearUsers".to_string(), e))
    }
}

#[cfg(test)]
mod tests {
    use super::ProxyServerSharedState;
    use crate::proxy::User;
    use std::time::Duration;

    #[tokio::test]
    async fn blocked_lookups_keep_slots_but_not_retiring_listener_runtime() {
        use std::sync::Arc;
        use tokio::sync::{oneshot, Semaphore};
        let service = ProxyServerSharedState::start_new();
        let budget = Arc::new(Semaphore::new(8));
        let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
        let mut gates = Vec::new();
        let mut lookups = Vec::new();
        for _ in 0..8 {
            let (release, gate) = std::sync::mpsc::channel();
            gates.push(release);
            let started = started_tx.clone();
            let budget = budget.clone();
            let handle = service.lookup_runtime.clone();
            lookups.push(tokio::spawn(async move {
                ProxyServerSharedState::run_user_lookup(&handle, budget, move || {
                    started.send(()).unwrap();
                    gate.recv().unwrap();
                    Ok(User::invalid_user(&crate::redirector::AuditEntry::empty()))
                })
                .await
            }));
        }
        for _ in 0..8 {
            started_rx.recv().await.unwrap();
        }
        assert_eq!(budget.available_permits(), 0);
        for lookup in lookups {
            lookup.abort();
            let Err(error) = lookup.await else {
                panic!("a blocked lookup caller must be cancellable");
            };
            assert!(error.is_cancelled());
        }
        assert_eq!(budget.available_permits(), 0);

        let handle = service.lookup_runtime.clone();
        let waiting_budget = budget.clone();
        let (retired_tx, retired_rx) = oneshot::channel();
        let listener = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let result = tokio::time::timeout(
                    Duration::from_millis(20),
                    ProxyServerSharedState::run_user_lookup(&handle, waiting_budget, || {
                        panic!("a ninth blocking job must not be submitted");
                    }),
                )
                .await;
                assert!(result.is_err());
            });
            drop(runtime);
            retired_tx.send(()).unwrap();
        });
        let retired = tokio::time::timeout(Duration::from_secs(2), retired_rx).await;
        // Always release the native-work substitutes before asserting, so a failed
        // retirement assertion cannot hang the test service runtime at destruction.
        for gate in gates {
            let _ = gate.send(());
        }
        retired.unwrap().unwrap();
        listener.join().unwrap();
        let all_slots = tokio::time::timeout(Duration::from_secs(2), budget.acquire_many(8))
            .await
            .unwrap()
            .unwrap();
        drop(all_slots);
    }

    #[tokio::test]
    async fn lookup_timeout_releases_socket_before_native_work_and_listener_exit() {
        use std::sync::Arc;
        use tokio::io::AsyncReadExt;
        let service = ProxyServerSharedState::start_new();
        let workers = Arc::new(tokio::sync::Semaphore::new(1));
        let sockets = Arc::new(tokio::sync::Semaphore::new(1));
        let lease = Arc::new(sockets.clone().acquire_owned().await.unwrap());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let (release, gate) = std::sync::mpsc::channel();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (retired_tx, retired_rx) = tokio::sync::oneshot::channel();
        let waiting_workers = workers.clone();
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let initialization = async move {
                    let _socket = (stream, lease);
                    ProxyServerSharedState::run_user_lookup(
                        &service.lookup_runtime,
                        waiting_workers,
                        move || {
                            started_tx.send(()).unwrap();
                            gate.recv().unwrap();
                            Ok(User::invalid_user(&crate::redirector::AuditEntry::empty()))
                        },
                    )
                    .await
                };
                assert!(
                    tokio::time::timeout(Duration::from_millis(50), initialization)
                        .await
                        .is_err()
                );
            });
            drop(runtime);
            retired_tx.send(()).unwrap();
        });
        started_rx.await.unwrap();
        let retired = tokio::time::timeout(Duration::from_secs(2), retired_rx).await;
        let socket_slots = sockets.available_permits();
        let worker_slots = workers.available_permits();
        let _ = release.send(());
        retired.unwrap().unwrap();
        thread.join().unwrap();
        assert_eq!(socket_slots, 1);
        assert_eq!(worker_slots, 0);
        assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
        let _returned = tokio::time::timeout(Duration::from_secs(2), workers.acquire())
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn lookup_failures_release_slots_and_remain_explicit() {
        let service = ProxyServerSharedState::start_new();
        let budget = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let error = ProxyServerSharedState::run_user_lookup(
            &service.lookup_runtime,
            budget.clone(),
            || {
                Err(crate::common::error::Error::Invalid(
                    "lookup fixture".to_string(),
                ))
            },
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(error, crate::common::error::Error::Invalid(_)));
        assert_eq!(budget.available_permits(), 1);
        let error = ProxyServerSharedState::run_user_lookup(
            &service.lookup_runtime,
            budget.clone(),
            || panic!("lookup panic fixture"),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(error, crate::common::error::Error::Io(_, _)));
        assert!(error.to_string().contains("Join user lookup worker"));
        assert_eq!(budget.available_permits(), 1);
        budget.close();
        let error =
            ProxyServerSharedState::run_user_lookup(&service.lookup_runtime, budget, || {
                panic!("closed budget must not submit work")
            })
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("Reserve user lookup worker"));
    }

    #[tokio::test]
    async fn expired_user_is_invalidated() {
        let state = ProxyServerSharedState::start_new_with_cache_ttl(Duration::ZERO);
        state
            .add_user(User {
                logon_id: 42,
                user_name: "user".to_string(),
                user_groups: vec!["old-group".to_string()],
            })
            .await
            .unwrap();

        assert!(state.get_user(42).await.unwrap().is_none());
        assert_eq!(state.get_users_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn unexpired_user_is_returned() {
        let state = ProxyServerSharedState::start_new_with_cache_ttl(Duration::from_secs(60));
        state
            .add_user(User {
                logon_id: 42,
                user_name: "user".to_string(),
                user_groups: vec!["current-group".to_string()],
            })
            .await
            .unwrap();

        let user = state.get_user(42).await.unwrap().unwrap();
        assert_eq!(user.user_groups, vec!["current-group"]);
        assert_eq!(state.get_users_count().await.unwrap(), 1);
    }
}
