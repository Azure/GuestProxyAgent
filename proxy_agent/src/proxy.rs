// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

//! This module contains the logic to get user and process details.
//! When eBPF redirects the http traffic, it writes the uid and pid information to the eBPF map.
//! The GPA service reads the audit/claims information via uid & pid.
//! The GPA service uses the audit/claims information to authorize the requests before forwarding to the remote endpoints.
//!
//! Example
//! ```rust
//! use proxy_agent::proxy;
//! use proxy_agent::shared_state::proxy_server_wrapper::ProxyServerSharedState;
//!
//! // Get the user details
//! let logon_id = 999u64;
//! let proxy_server_shared_state = ProxyServerSharedState::start_new();
//! let user = proxy::get_user(logon_id, proxy_server_shared_state.clone()).unwrap();
//!
//! // Get the process details
//! let pid = std::process::id();
//! let process = proxy::Process::from_pid(pid);
//!
//! // Get the claims from the audit entry
//! let mut entry = proxy::AuditEntry::empty();
//! entry.logon_id = 999; // LocalSystem logon_id
//! entry.process_id = std::process::id();
//! entry.destination_ipv4 = 0x10813FA8;
//! entry.destination_port = 80;
//! entry.is_admin = 1;
//! let claims = proxy::Claims::from_audit_entry(&entry, "127.0.0.1".parse().unwrap(), proxy_server_shared_state.clone()).unwrap();
//! println!("{}", serde_json::to_string(&claims).unwrap());
//! ```

pub mod authorization_rules;
pub mod canonical;
mod connection_limits;
pub mod proxy_authorizer;
pub mod proxy_connection;
pub mod proxy_server;
pub mod proxy_summary;

#[cfg(windows)]
mod windows;

use crate::redirector::AuditEntry;
use crate::shared_state::proxy_server_wrapper::ProxyServerSharedState;
use crate::{common::result::Result, proxy::proxy_connection::ConnectionLogger};
use proxy_agent_shared::logger::LoggerLevel;
use serde_derive::{Deserialize, Serialize};
use std::{ffi::OsString, net::IpAddr, path::PathBuf};

#[derive(Serialize, Deserialize, Clone)]
#[allow(non_snake_case)]
pub struct Claims {
    pub userId: u64,
    pub userName: String,
    pub userGroups: Vec<String>,
    pub processId: u32,
    #[serde(with = "os_string_as_string")]
    pub processName: OsString,
    pub processFullPath: PathBuf,
    #[serde(default)]
    pub processExecutableDevice: u64,
    #[serde(default)]
    pub processExecutableInode: u64,
    #[serde(default)]
    pub processExecutableIdentityValid: bool,
    pub processCmdLine: String,
    pub runAsElevated: bool,
    pub clientIp: String,
    pub clientPort: u16,
}

/// Serialize/deserialize an `OsString` as a human-readable UTF-8 string instead
/// of serde's default platform-tagged byte array (e.g. `{"Unix":[112,121,...]}`
/// or `{"Windows":[87,105,...]}`). Non-UTF-8 bytes are replaced lossily.
mod os_string_as_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::ffi::OsString;

    pub fn serialize<S>(value: &OsString, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_string_lossy())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<OsString, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(OsString::from(s))
    }
}

struct Process {
    pub command_line: String,
    pub name: OsString,
    pub exe_full_name: PathBuf,
    pub pid: u32,
}

#[derive(Clone)]
pub struct User {
    pub logon_id: u64,
    pub user_name: String,
    pub user_groups: Vec<String>,
}

const UNDEFINED: &str = "undefined";
const EMPTY: &str = "empty";
const MAX_CMD_ARGS: usize = 4;

async fn get_user(
    logon_id: u64,
    proxy_server_shared_state: ProxyServerSharedState,
) -> Result<User> {
    // cache the logon_id -> user_name
    if let Ok(Some(user)) = proxy_server_shared_state.get_user(logon_id).await {
        Ok(user)
    } else {
        let user = proxy_server_shared_state.lookup_user(logon_id).await?;
        if let Err(_e) = proxy_server_shared_state.add_user(user.clone()).await {
            #[cfg(test)]
            eprintln!("Failed to add user: {_e} to cache");
        }
        Ok(user)
    }
}

/// Get process information (executable path and command line) for the given process ID.
/// Reads directly from the /proc filesystem on Linux for better performance.
/// Returns (executable path, command line). If the process information cannot be retrieved, returns (empty path, "undefined" command line).
/// Remarks: both /proc/{pid}/exe and /proc/{pid}/cmdline are universally supported across all Linux distributions since kernel 1.0
/// Remarks: Do not use sysinfo::System::refresh_process_specifics(pid, refresh_kind) to get this information,
///     as it reads all files from /proc/{pid}/* and Create Process struct with all fields,
///     which is very inefficient when we only need the executable path and command line.
#[cfg(not(windows))]
fn get_process_info(process_id: u32) -> Result<(PathBuf, String)> {
    // Get executable path from /proc/{pid}/exe symlink
    let exe_path = format!("/proc/{}/exe", process_id);
    let process_name = std::fs::read_link(&exe_path).map_err(|e| {
        use crate::common::error::Error;

        Error::Io(format!("read link '{}' failed", exe_path), e)
    })?;

    // Get command line from /proc/{pid}/cmdline (null-separated arguments)
    let cmdline_path = format!("/proc/{}/cmdline", process_id);
    let bytes = std::fs::read(&cmdline_path).map_err(|e| {
        use crate::common::error::Error;

        Error::Io(format!("read file '{}' failed", cmdline_path), e)
    })?;

    // cmdline is null-separated; take only the first few arguments
    // to avoid capturing credentials in later args
    let process_cmd_line = bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .take(MAX_CMD_ARGS)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect::<Vec<String>>()
        .join(" ");

    Ok((process_name, process_cmd_line))
}

impl Claims {
    pub fn empty() -> Self {
        Claims {
            userId: 0,
            userName: EMPTY.to_string(),
            userGroups: Vec::new(),
            processId: 0,
            processName: OsString::from(EMPTY),
            processFullPath: PathBuf::from(EMPTY),
            processExecutableDevice: 0,
            processExecutableInode: 0,
            processExecutableIdentityValid: false,
            processCmdLine: EMPTY.to_string(),
            runAsElevated: false,
            clientIp: EMPTY.to_string(),
            clientPort: 0,
        }
    }

    /// Constructs a `Claims` object from an `AuditEntry`.
    ///
    /// # Arguments
    ///
    /// * `entry` - The audit entry containing process and user information.
    /// * `client_ip` - The IP address of the client.
    /// * `client_port` - The port of the client.
    /// * `logger` - Optional connection logger for logging warnings.
    /// * `proxy_server_shared_state` - Shared state of the proxy server.
    ///
    /// # Returns
    ///
    /// A `Claims` object populated with information from the audit entry and process/user lookup.
    /// # Errors
    ///
    /// This function does not return a `Result`, but it may log warnings if it fails to retrieve process or user information.
    /// So, this function is designed to handle errors gracefully by logging warnings with partial claims rather than errors propagating.
    ///     It is behavior change to support audit mode where missing process or user information is handled gracefully.
    ///     Even in enforce mode, missing process or user information will defer the authorization check if such information is required or not.
    pub async fn from_audit_entry(
        entry: &AuditEntry,
        client_ip: IpAddr,
        client_port: u16,
        mut logger: Option<&mut ConnectionLogger>,
        proxy_server_shared_state: ProxyServerSharedState,
    ) -> Self {
        let p = match Process::from_pid(entry.process_id) {
            Ok(process) => process,
            Err(e) => {
                if let Some(logger) = logger.as_mut() {
                    logger.write(
                        LoggerLevel::Warn,
                        format!("Failed to get process from PID {}: {}", entry.process_id, e),
                    );
                } else {
                    crate::common::logger::write_warning(format!(
                        "Failed to get process from PID {}: {}",
                        entry.process_id, e
                    ));
                }

                // Return an Invalid process Info for the given audit entry
                Process::invalid_process(entry)
            }
        };
        let u = match get_user(entry.logon_id, proxy_server_shared_state).await {
            Ok(user) => user,
            Err(e) => {
                if let Some(logger) = logger.as_mut() {
                    logger.write(
                        LoggerLevel::Warn,
                        format!("Failed to get user for logon ID {}: {}", entry.logon_id, e),
                    );
                } else {
                    crate::common::logger::write_warning(format!(
                        "Failed to get user for logon ID {}: {}",
                        entry.logon_id, e
                    ));
                }
                // Return an Invalid user Info for the given audit entry
                User::invalid_user(entry)
            }
        };
        Claims {
            userId: entry.logon_id,
            userName: u.user_name.clone(),
            userGroups: u.user_groups.clone(),
            processId: p.pid,
            processName: p.name,
            processFullPath: p.exe_full_name,
            processExecutableDevice: entry.executable_device,
            processExecutableInode: entry.executable_inode,
            processExecutableIdentityValid: entry.executable_identity_valid,
            processCmdLine: p.command_line.clone(),
            runAsElevated: entry.is_admin == 1,
            clientIp: client_ip.to_string(),
            clientPort: client_port,
        }
    }
}

impl Process {
    pub fn from_pid(pid: u32) -> Result<Self> {
        let (process_full_path, cmd);
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Threading::{
                PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
            };

            let options = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;

            // handler is successfully obtained at this point, or return error via get_process_handler
            let handler = proxy_agent_shared::windows::get_process_handler(pid, options)?;

            // Get process info directly - if either fails, the process may have exited
            process_full_path = match windows::get_process_full_name(handler) {
                Ok(path) => path,
                Err(e) => {
                    // close the handle before returning the error
                    _ = proxy_agent_shared::windows::close_handler(handler);
                    return Err(e);
                }
            };
            cmd = match windows::get_process_cmd(handler) {
                Ok(cmd_line) => cmd_line,
                Err(e) => {
                    // close the handle before returning the error
                    _ = proxy_agent_shared::windows::close_handler(handler);
                    return Err(e);
                }
            };

            // close the handle in normal case after successfully getting process info
            if let Err(_e) = proxy_agent_shared::windows::close_handler(handler) {
                #[cfg(test)]
                println!("Failed to close process handler: {_e}");
            }
        }
        #[cfg(not(windows))]
        {
            let process_info = get_process_info(pid)?;
            process_full_path = process_info.0;
            cmd = process_info.1;
        }

        // Do not redact the secrets in the command line at proxying time,
        // because the command line is used for authorization and redacting it may break the authorization.
        // Instead, redact the secrets in the command line in background before logging or send out.
        // let cmd = proxy_agent_shared::secrets_redactor::redact_secrets_string(cmd);

        let process_name = process_full_path
            .file_name()
            .unwrap_or_default()
            .to_os_string();

        Ok(Process {
            command_line: cmd,
            name: process_name,
            exe_full_name: process_full_path,
            pid,
        })
    }

    /// Returns an invalid process structure for the given audit entry.
    /// Returns a process structure with empty fields for the given audit entry.
    /// This is used when the process information cannot be retrieved successfully.
    /// Check the event logs or audit logs to understand why the process information could not be retrieved.
    pub fn invalid_process(entry: &AuditEntry) -> Process {
        Process {
            pid: entry.process_id,
            name: OsString::from(EMPTY),
            exe_full_name: PathBuf::from(EMPTY),
            command_line: EMPTY.to_string(),
        }
    }
}

impl User {
    pub fn from_logon_id(logon_id: u64) -> Result<Self> {
        let user_name;
        let mut user_groups: Vec<String> = Vec::new();

        #[cfg(windows)]
        {
            let user = windows::get_user(logon_id)?;
            user_name = user.0;
            for g in user.1 {
                user_groups.push(g.to_string());
            }
        }
        #[cfg(not(windows))]
        {
            match uzers::get_user_by_uid(logon_id as u32) {
                Some(u) => {
                    user_name = u.name().to_string_lossy().to_string();
                    let g: Option<Vec<uzers::Group>> =
                        uzers::get_user_groups(&user_name, u.primary_group_id());

                    if let Some(groups) = g {
                        for group in groups {
                            user_groups.push(group.name().to_string_lossy().to_string());
                        }
                    }
                }
                None => user_name = UNDEFINED.to_string(),
            }
        }

        Ok(User {
            logon_id,
            user_name,
            user_groups,
        })
    }

    /// Returns an invalid user structure for the given audit entry.
    /// Returns a user structure with empty fields for the given audit entry.
    /// This is used when the user information cannot be retrieved successfully.
    /// Check the event logs or audit logs to understand why the user information could not be retrieved.
    pub fn invalid_user(entry: &AuditEntry) -> User {
        User {
            logon_id: entry.logon_id,
            user_name: UNDEFINED.to_string(),
            user_groups: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Claims;
    use crate::{
        redirector::AuditEntry, shared_state::proxy_server_wrapper::ProxyServerSharedState,
    };
    use std::net::IpAddr;

    // D1 characterization only: these tests record the current authorization
    // behavior, not approval of treating unavailable identities as ordinary strings.
    mod partial_claims {
        use super::*;
        use crate::common::constants;
        use crate::key_keeper::key::AuthorizationItem;
        use crate::proxy::{
            authorization_rules::ComputedAuthorizationItem,
            proxy_authorizer::{self, AuthorizeResult},
            proxy_connection::ConnectionLogger,
            Process, User,
        };
        use serde_json::{json, Value};
        use std::{ffi::OsString, path::PathBuf};

        const DESTINATIONS: [(&str, u16); 3] = [
            (constants::IMDS_IP, constants::IMDS_PORT),
            (constants::WIRE_SERVER_IP, constants::WIRE_SERVER_PORT),
            (constants::GA_PLUGIN_IP, constants::GA_PLUGIN_PORT),
        ];

        fn unavailable_entry() -> AuditEntry {
            let mut entry = AuditEntry::empty();
            entry.process_id = 0;
            entry.logon_id = u64::MAX;
            entry.executable_device = 17;
            entry.executable_inode = 29;
            entry.executable_identity_valid = true;
            assert!(Process::from_pid(entry.process_id).is_err());
            #[cfg(windows)]
            assert!(User::from_logon_id(entry.logon_id).is_err());
            // Linux's missing-UID path succeeds with an undefined name, rather
            // than exercising the Windows user-lookup-error fallback.
            #[cfg(not(windows))]
            {
                let user = User::from_logon_id(entry.logon_id).unwrap();
                assert_eq!(user.user_name, "undefined");
                assert!(user.user_groups.is_empty());
            }
            entry
        }

        async fn claims_from_entry(entry: &AuditEntry, state: ProxyServerSharedState) -> Claims {
            Claims::from_audit_entry(
                entry,
                IpAddr::from([192, 0, 2, 7]),
                43210,
                Some(&mut ConnectionLogger::new(0, 0)),
                state,
            )
            .await
        }

        fn policy(
            mode: &str,
            default_access: &str,
            path: &str,
            identity: Value,
        ) -> ComputedAuthorizationItem {
            let item: AuthorizationItem = serde_json::from_value(json!({
                "id": "partial-claims",
                "mode": mode,
                "defaultAccess": default_access,
                "rules": {
                    "privileges": [{"name": "read", "path": path}],
                    "identities": [identity],
                    "roles": [{"name": "reader", "privileges": ["read"]}],
                    "roleAssignments": [{"role": "reader", "identities": ["caller"]}]
                }
            }))
            .unwrap();
            ComputedAuthorizationItem::from_authorization_item(item)
        }

        fn assert_authorization(
            claims: &Claims,
            destination: (&str, u16),
            rules: Option<ComputedAuthorizationItem>,
            expected: &AuthorizeResult,
            case: &str,
        ) {
            let uri = "/metadata/instance".parse().unwrap();
            assert!(!proxy_agent_shared::hyper_client::should_skip_sig(
                &hyper::Method::GET,
                &uri
            ));
            let actual = proxy_authorizer::authorize(
                destination.0.to_string(),
                destination.1,
                &mut ConnectionLogger::new(0, 0),
                uri,
                hyper::Method::GET,
                claims.clone(),
                rules,
            );
            assert!(&actual == expected, "{}: {case}", destination.0);
        }

        #[tokio::test]
        async fn preserves_audit_and_client_fields_when_enrichment_is_unavailable() {
            let mut entry = unavailable_entry();
            for (is_admin, valid) in [(0, false), (1, true), (2, true)] {
                entry.is_admin = is_admin;
                entry.executable_identity_valid = valid;
                let claims = claims_from_entry(&entry, ProxyServerSharedState::start_new()).await;
                assert_eq!(claims.userId, entry.logon_id);
                assert_eq!(claims.processId, entry.process_id);
                assert_eq!(claims.processExecutableDevice, entry.executable_device);
                assert_eq!(claims.processExecutableInode, entry.executable_inode);
                assert_eq!(claims.processExecutableIdentityValid, valid);
                assert_eq!(claims.runAsElevated, is_admin == 1);
                assert_eq!(claims.clientIp, "192.0.2.7");
                assert_eq!(claims.clientPort, 43210);
                assert_eq!(claims.processName, OsString::from("empty"));
                assert_eq!(claims.processFullPath, PathBuf::from("empty"));
                assert_eq!(claims.processCmdLine, "empty");
                assert_eq!(claims.userName, "undefined");
                assert!(claims.userGroups.is_empty());
            }
        }

        #[tokio::test]
        async fn failed_enrichment_does_not_discard_the_other_identity() {
            let mut entry = unavailable_entry();
            let state = ProxyServerSharedState::start_new();
            state
                .add_user(User {
                    logon_id: entry.logon_id,
                    user_name: "synthetic-user".to_string(),
                    user_groups: vec!["synthetic-group".to_string()],
                })
                .await
                .unwrap();
            let claims = claims_from_entry(&entry, state).await;
            assert_eq!(claims.processName, OsString::from("empty"));
            assert_eq!(claims.userName, "synthetic-user");
            assert_eq!(claims.userGroups, vec!["synthetic-group"]);

            entry.process_id = std::process::id();
            let process = Process::from_pid(entry.process_id).unwrap();
            let claims = claims_from_entry(&entry, ProxyServerSharedState::start_new()).await;
            assert_eq!(claims.processId, process.pid);
            assert_eq!(claims.processName, process.name);
            assert_eq!(claims.processFullPath, process.exe_full_name);
            // Do not dump the host test process command line on failure.
            assert!(claims.processCmdLine == process.command_line);
            assert_eq!(claims.userName, "undefined");
            assert!(claims.userGroups.is_empty());
        }

        #[tokio::test]
        async fn defaults_and_modes_still_apply_to_partial_claims() {
            let mut entry = unavailable_entry();
            entry.is_admin = 1;
            let claims = claims_from_entry(&entry, ProxyServerSharedState::start_new()).await;
            for destination in DESTINATIONS {
                assert_authorization(
                    &claims,
                    destination,
                    None,
                    &AuthorizeResult::Ok,
                    "no policy",
                );
                for (mode, default_access, expected) in [
                    ("audit", "allow", AuthorizeResult::Ok),
                    ("enforce", "allow", AuthorizeResult::Ok),
                    ("audit", "deny", AuthorizeResult::OkWithAudit),
                    ("enforce", "deny", AuthorizeResult::Forbidden),
                ] {
                    // An unmatched privilege must use defaultAccess; this is
                    // distinct from a matched privilege with a failed identity.
                    for rules in [
                        policy(
                            mode,
                            default_access,
                            "/unmatched",
                            json!({"name": "caller", "userName": "synthetic-user"}),
                        ),
                        ComputedAuthorizationItem::from_authorization_item(AuthorizationItem {
                            id: "partial-claims-no-rules".to_string(),
                            mode: mode.to_string(),
                            defaultAccess: default_access.to_string(),
                            rules: None,
                        }),
                    ] {
                        assert_authorization(
                            &claims,
                            destination,
                            Some(rules),
                            &expected,
                            &format!("{mode}, default {default_access}, unmatched or absent rules"),
                        );
                    }
                }
            }
        }

        #[tokio::test]
        async fn literal_placeholders_can_match_but_missing_constraints_do_not() {
            let claims =
                claims_from_entry(&unavailable_entry(), ProxyServerSharedState::start_new()).await;
            // These are current string collisions, not a desired unknown-identity policy.
            for (identity, matches) in [
                (json!({"processName": "empty"}), true),
                (json!({"userName": "undefined"}), true),
                // Windows compares path strings; Linux exePath instead checks
                // kernel executable identity and is not a placeholder-string match.
                #[cfg(windows)]
                (json!({"exePath": "empty"}), true),
                #[cfg(windows)]
                (json!({"exePath": "synthetic-path"}), false),
                (
                    json!({"processName": "empty", "userName": "undefined"}),
                    true,
                ),
                (
                    json!({"processName": "synthetic-process", "userName": "undefined"}),
                    false,
                ),
                (
                    json!({"processName": "empty", "userName": "synthetic-user"}),
                    false,
                ),
                (json!({"groupName": "undefined"}), false),
                (
                    json!({"userName": "undefined", "groupName": "undefined"}),
                    false,
                ),
            ] {
                for (mode, denied) in [
                    ("audit", AuthorizeResult::OkWithAudit),
                    ("enforce", AuthorizeResult::Forbidden),
                ] {
                    let mut identity = identity.clone();
                    identity["name"] = json!("caller");
                    // Default allow cannot rescue a failed identity once the
                    // request matches a privilege; use deny for the positive controls.
                    let rules = policy(
                        mode,
                        if matches { "deny" } else { "allow" },
                        "/metadata/instance",
                        identity.clone(),
                    );
                    assert_authorization(
                        &claims,
                        DESTINATIONS[0],
                        Some(rules),
                        &if matches { AuthorizeResult::Ok } else { denied },
                        &format!("{mode}, identity {identity}"),
                    );
                }
            }
        }

        #[tokio::test]
        async fn elevation_gates_are_not_softened_by_partial_claims_or_audit_mode() {
            let mut entry = unavailable_entry();
            for elevated in [false, true] {
                entry.is_admin = i32::from(elevated);
                let claims = claims_from_entry(&entry, ProxyServerSharedState::start_new()).await;
                for destination in DESTINATIONS {
                    let allowed = elevated || destination == DESTINATIONS[0];
                    for rules in [
                        None,
                        Some(policy(
                            "audit",
                            "allow",
                            "/unmatched",
                            json!({"name": "caller"}),
                        )),
                        Some(policy(
                            "audit",
                            "deny",
                            "/metadata/instance",
                            json!({"name": "caller", "processName": "empty", "userName": "undefined"}),
                        )),
                    ] {
                        assert_authorization(
                            &claims,
                            destination,
                            rules,
                            &if allowed { AuthorizeResult::Ok } else { AuthorizeResult::Forbidden },
                            "elevation gate with no policy, default allow, or matching placeholders",
                        );
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn user_test() {
        let logon_id;
        let expected_user_name;
        #[cfg(windows)]
        {
            logon_id = 999u64;
            expected_user_name = "SYSTEM";
        }
        #[cfg(not(windows))]
        {
            logon_id = 0u64;
            expected_user_name = "root";
        }
        let proxy_server_shared_state = ProxyServerSharedState::start_new();

        let user = super::get_user(logon_id, proxy_server_shared_state.clone())
            .await
            .unwrap();
        println!("UserName: {}", user.user_name);
        println!("UserGroups: {}", user.user_groups.join(", "));
        assert_eq!(expected_user_name, user.user_name, "user name mismatch.");
        #[cfg(windows)]
        {
            assert_eq!(0, user.user_groups.len(), "SYSTEM has no group.");
        }
        #[cfg(not(windows))]
        {
            assert!(
                !user.user_groups.is_empty(),
                "user_groups should not be empty."
            );
        }

        // test the USERS.len will not change
        let len = proxy_server_shared_state.get_users_count().await.unwrap();
        _ = super::get_user(logon_id, proxy_server_shared_state.clone());
        _ = super::get_user(logon_id, proxy_server_shared_state.clone());
        _ = super::get_user(logon_id, proxy_server_shared_state.clone());
        _ = super::get_user(logon_id, proxy_server_shared_state.clone());
        assert_eq!(
            len,
            proxy_server_shared_state.get_users_count().await.unwrap(),
            "users count should not change"
        )
    }

    #[tokio::test]
    async fn entry_to_claims() {
        let mut entry = AuditEntry::empty();
        entry.logon_id = 999; // LocalSystem logon_id
        entry.process_id = std::process::id();
        entry.destination_ipv4 = 0x10813FA8;
        entry.destination_port = 80;
        entry.is_admin = 1;
        let proxy_server_shared_state = ProxyServerSharedState::start_new();

        let claims = Claims::from_audit_entry(
            &entry,
            IpAddr::from([127, 0, 0, 1]),
            0,    // doesn't matter for this test
            None, // No logger for this test
            proxy_server_shared_state.clone(),
        )
        .await;
        println!("{}", serde_json::to_string(&claims).unwrap());

        assert!(claims.runAsElevated, "runAsElevated must be true");
        assert_ne!(String::new(), claims.userName, "userName cannot be empty.");
        assert!(
            !claims.processName.is_empty(),
            "processName cannot be empty."
        );
        assert!(
            !claims.processFullPath.as_os_str().is_empty(),
            "processFullPath cannot be empty."
        );
        assert_ne!(
            claims.processName,
            claims.processFullPath.as_os_str(),
            "processName and processFullPath should not be the same."
        );
        assert_ne!(
            String::new(),
            claims.processCmdLine,
            "processCmdLine cannot be empty."
        );
    }
}
