// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT
// cspell:ignore Ctoken

//! This module contains the KeyStatus and Key structs and the logic to latch the key from the wire server.
//! The KeyStatus struct contains the status of the key and the access control rule details from the wire server.
//! The Key struct contains the key details that are latched from the wire server.
//!
//! Example
//! ```rust
//! use proxy_agent::common::constants;
//! use proxy_agent::key_keeper::key::{Key, KeyStatus};
//! use hyper::Uri;
//!
//! let base_url: Uri = format!("http://{}:{}", constants::WIRE_SERVER_IP, constants::WIRE_SERVER_PORT).parse().unwrap();
//! let status = KeyStatus::get_status(base_url.clone()).await.unwrap();
//!
//! // acquire the key if the has not attest yet
//! let key = Key::acquire_key(base_url.clone()).await.unwrap();
//!
//! // attest the key
//! Key::attest_key(base_url.clone(), &key).await.unwrap();
//!
//! ```

use crate::{
    common::{
        constants,
        error::{Error, KeyErrorType},
        logger,
        result::Result,
    },
    proxy::{proxy_connection::ConnectionLogger, Claims},
};
use base64::{engine::general_purpose, Engine as _};
use http::{Method, StatusCode};
use hyper::Uri;
use proxy_agent_shared::hyper_client;
use proxy_agent_shared::logger::LoggerLevel;
use serde_derive::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
#[cfg(windows)]
use std::path::PathBuf;
use std::{ffi::OsString, time::Duration};

const AUDIT_MODE: &str = "audit";
const ENFORCE_MODE: &str = "enforce";
const DISABLED_MODE: &str = "disabled";
//const ALLOW_DEFAULT_ACCESS: &str = "allow";
//const DENY_DEFAULT_ACCESS: &str = "deny";

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct KeyStatus {
    // The authorization scheme;
    // defines what the scheme is along with what algorithms will be used.
    // Only Azure-HMAC-SHA256 exists in V1.
    authorizationScheme: String,
    // How the guest fetches the key. Either http or vtpm.
    keyDeliveryMethod: String,
    // An integer representing the incarnation of the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    keyIncarnationId: Option<u32>,
    // Unique ID of the key
    pub keyGuid: Option<String>,
    // In AuthZ paradigms, specifies what keys are expected for validation. In AuthN paradigms,
    // specifies what keys are expected for telemetry purposes.
    // Exact values are TBD, but could include things like user id.
    requiredClaimsHeaderPairs: Option<Vec<String>>,
    // One of Disabled, Audit, Wireserver, WireserverAndImds. valid at version 1.0
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secureChannelState: Option<String>,
    // Indicates if the secure channel is enabled. valid at version 2.0
    pub secureChannelEnabled: Option<bool>,
    pub version: String,
    // Authorization rules for guest to evaluate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorizationRules: Option<AuthorizationRules>,
}

#[derive(Serialize, Deserialize, Clone)]
#[allow(non_snake_case)]
pub struct AuthorizationRules {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imds: Option<AuthorizationItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wireserver: Option<AuthorizationItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostga: Option<AuthorizationItem>,
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct AuthorizationItem {
    // The default access: allow, deny
    pub defaultAccess: String,
    // disabled, audit, enforce
    pub mode: String,
    // reference: SIG artifact resource id / inline: hashOfRules
    pub id: String,
    // This is the RBAC settings of how user can specify which process/user can access to which privilege
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rules: Option<AccessControlRules>,
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct AccessControlRules {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub privileges: Option<Vec<Privilege>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<Role>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identities: Option<Vec<Identity>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roleAssignments: Option<Vec<RoleAssignment>>,
}

impl Clone for AuthorizationItem {
    fn clone(&self) -> Self {
        let rules = self.rules.as_ref().map(|r| AccessControlRules {
            privileges: match r.privileges {
                Some(ref p) => {
                    let mut privileges: Vec<Privilege> = Vec::new();
                    for privilege in p {
                        privileges.push(privilege.clone());
                    }
                    Some(privileges)
                }
                None => None,
            },
            roles: match r.roles {
                Some(ref r) => {
                    let mut roles: Vec<Role> = Vec::new();
                    for role in r {
                        roles.push(role.clone());
                    }
                    Some(roles)
                }
                None => None,
            },
            identities: match r.identities {
                Some(ref i) => {
                    let mut identities: Vec<Identity> = Vec::new();
                    for identity in i {
                        identities.push(identity.clone());
                    }
                    Some(identities)
                }
                None => None,
            },
            roleAssignments: match r.roleAssignments {
                Some(ref r) => {
                    let mut role_assignments: Vec<RoleAssignment> = Vec::new();
                    for role_assignment in r {
                        role_assignments.push(role_assignment.clone());
                    }
                    Some(role_assignments)
                }
                None => None,
            },
        });
        AuthorizationItem {
            defaultAccess: self.defaultAccess.to_string(),
            mode: self.mode.to_string(),
            rules,
            id: self.id.to_string(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct Privilege {
    pub name: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queryParameters: Option<HashMap<String, String>>,
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct Role {
    pub name: String,
    pub privileges: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct Identity {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub userName: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groupName: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exePath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processName: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct RoleAssignment {
    pub role: String,
    pub identities: Vec<String>,
}

impl Clone for Privilege {
    fn clone(&self) -> Self {
        Privilege {
            name: self.name.to_string(),
            path: self.path.to_string(),
            queryParameters: self.queryParameters.clone(),
        }
    }
}

fn normalize_dot_segments(path: &str) -> Cow<'_, str> {
    // Relative rule paths are not origin-form aliases; in particular, `.`
    // must not become an empty prefix that matches every request.
    if !path.starts_with('/') || !path.split('/').any(|segment| segment == ".") {
        return Cow::Borrowed(path);
    }

    let mut segments = path.split('/').peekable();
    let mut normalized = Vec::new();
    while let Some(segment) = segments.next() {
        if segment == "." {
            // A final dot represents a trailing slash; keep the other empty
            // segments so this does not change legacy repeated-slash matching.
            if segments.peek().is_none() && !normalized.is_empty() {
                normalized.push("");
            }
        } else {
            normalized.push(segment);
        }
    }
    Cow::Owned(normalized.join("/"))
}

impl Privilege {
    /// Note: `self.path` and `self.queryParameters` keys/values are expected to be
    /// pre-lowercased (done in `ComputedAuthorizationItem::from_authorization_item`).
    /// `lowered_request_path` should be the percent-decoded, lowercased request path.
    pub fn is_match(
        &self,
        logger: &mut ConnectionLogger,
        request_url: &Uri,
        lowered_request_path: &str,
    ) -> bool {
        logger.write(
            LoggerLevel::Trace,
            format!("Start to match privilege '{}'", self.name),
        );

        // The decoded path may contain '?' if the attacker encoded it as %3F.
        // Split so we match only the path portion, and extract any embedded query parameters.
        let (actual_path, embedded_query) = match lowered_request_path.find('?') {
            Some(pos) => (
                &lowered_request_path[..pos],
                Some(&lowered_request_path[pos + 1..]),
            ),
            None => (lowered_request_path, None),
        };

        // Normalize request separators and standalone dots on both sides for
        // matching only; query matching and forwarding still use the original URI.
        let actual_path = if actual_path.contains('\\') {
            Cow::Owned(actual_path.replace('\\', "/"))
        } else {
            Cow::Borrowed(actual_path)
        };
        let actual_path = normalize_dot_segments(&actual_path);
        let privilege_path = normalize_dot_segments(&self.path);
        if actual_path.starts_with(privilege_path.as_ref()) {
            logger.write(
                LoggerLevel::Trace,
                format!("Matched privilege path '{}'", self.path),
            );

            if let Some(query_parameters) = &self.queryParameters {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Start to match query_parameters from privilege '{}'",
                        self.name
                    ),
                );

                // Collect query pairs from the URI query string.
                let mut all_query_pairs = hyper_client::query_pairs(request_url);

                // Also collect query pairs embedded in the decoded path (from encoded %3F).
                // These are already percent-decoded and lowercased from lowered_request_path.
                if let Some(eq) = embedded_query {
                    for pair in eq.split('&') {
                        let mut split = pair.splitn(2, '=');
                        let key = split.next().unwrap_or("");
                        if key.is_empty() {
                            continue;
                        }
                        let value = split.next().unwrap_or("");
                        all_query_pairs.push((key.to_string(), value.to_string()));
                    }
                }

                for (key, value) in query_parameters {
                    // Percent-decode query keys/values before matching to prevent encoded bypass attacks.
                    match all_query_pairs.iter().find(|(k, _)| {
                        percent_encoding::percent_decode_str(k)
                            .decode_utf8_lossy()
                            .to_lowercase()
                            == *key
                    }) {
                        Some((_, v)) => {
                            let decoded_v =
                                percent_encoding::percent_decode_str(v).decode_utf8_lossy();
                            if decoded_v.to_lowercase() == *value {
                                logger.write(
                                    LoggerLevel::Trace,
                                    format!(
                                        "Matched query_parameters '{}:{}' from privilege '{}'",
                                        key, v, self.name
                                    ),
                                );
                            } else {
                                logger.write(
                                    LoggerLevel::Trace,
                                        format!("Not matched query_parameters value '{}' from privilege '{}'", key, self.name),
                                    );
                                return false;
                            }
                        }
                        None => {
                            logger.write(
                                LoggerLevel::Trace,
                                format!(
                                    "Not matched query_parameters key '{}' from privilege '{}'",
                                    key, self.name
                                ),
                            );
                            return false;
                        }
                    }
                }
            }
            return true;
        }
        false
    }
}

impl Clone for Role {
    fn clone(&self) -> Self {
        Role {
            name: self.name.to_string(),
            privileges: self.privileges.clone(),
        }
    }
}

impl Clone for Identity {
    fn clone(&self) -> Self {
        Identity {
            name: self.name.to_string(),
            userName: self.userName.clone(),
            groupName: self.groupName.clone(),
            exePath: self.exePath.clone(),
            processName: self.processName.clone(),
        }
    }
}

impl Identity {
    pub fn is_match(&self, logger: &mut ConnectionLogger, claims: &Claims) -> bool {
        logger.write(
            LoggerLevel::Trace,
            format!("Start to match identity '{}'", self.name),
        );
        if let Some(ref user_name) = self.userName {
            if *user_name == claims.userName {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Matched user name '{}' from identity '{}'",
                        user_name, self.name
                    ),
                );
            } else {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Not matched user name '{}' from identity '{}'",
                        user_name, self.name
                    ),
                );
                return false;
            }
        }
        if let Some(ref process_name) = self.processName {
            let process_name_os: OsString = process_name.into();
            if process_name_os == claims.processName {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Matched process name '{}' from identity '{}'",
                        process_name, self.name
                    ),
                );
            } else {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Not matched process name '{}' from identity '{}'",
                        process_name, self.name
                    ),
                );
                return false;
            }
        }
        if let Some(ref exe_path) = self.exePath {
            #[cfg(not(windows))]
            {
                use std::os::unix::fs::MetadataExt;

                let metadata = match std::fs::metadata(exe_path) {
                    Ok(metadata) => metadata,
                    Err(err) => {
                        logger.write(
                            LoggerLevel::Warn,
                            format!(
                                "Could not resolve executable identity '{}' from identity '{}': {}",
                                exe_path, self.name, err
                            ),
                        );
                        return false;
                    }
                };
                if !claims.processExecutableIdentityValid {
                    logger.write(
                        LoggerLevel::Warn,
                        format!(
                            "Kernel executable identity unavailable for identity '{}'",
                            self.name
                        ),
                    );
                    return false;
                }
                // Authorize by file identity, not by path: the eBPF hook captured the
                // (device, inode) of the caller's mapped executable, which a bind mount
                // or symlink over `exePath` cannot change. Compare it with the file that
                // `exePath` resolves to in GPA's own (trusted) mount namespace. A mismatch
                // means the caller is a different file than the one the rule allows, even
                // if its `/proc/<pid>/exe` path text looks identical.
                // stat's st_dev uses the userspace encoding, but the eBPF value is the
                // kernel's internal s_dev, so re-encode before comparing.
                // Btrfs `stat` reports a per-subvolume device (`btrfs_getattr` sets
                // `stat->dev = root->anon_dev`), not the superblock `s_dev` the eBPF hook reads:
                // https://github.com/torvalds/linux/blob/master/fs/btrfs/inode.c
                // So fall back to mountinfo's device (verified on Ubuntu 6.8 Btrfs). Known limit: on
                // SLES 15 SP4 Btrfs no userspace value equals the eBPF s_dev (eBPF 45, mountinfo 46,
                // stat/maps 47), so exePath there fails closed (deny).
                // More details: https://github.com/Azure/GuestProxyAgent/issues/440
                let stat_dev = crate::common::linux::kernel_dev_from_st_dev(metadata.dev());
                let sb_dev = if stat_dev == claims.processExecutableDevice {
                    None
                } else {
                    crate::common::linux::sb_dev_of_path(exe_path)
                };
                let device_matches = stat_dev == claims.processExecutableDevice
                    || sb_dev == Some(claims.processExecutableDevice);
                if metadata.ino() != claims.processExecutableInode || !device_matches {
                    logger.write(
                        LoggerLevel::Trace,
                        format!(
                            "Not matched executable identity '{}' from identity '{}': kernel dev={} ino={}, file stat dev={} sb dev={:?} ino={}",
                            exe_path,
                            self.name,
                            claims.processExecutableDevice,
                            claims.processExecutableInode,
                            stat_dev,
                            sb_dev,
                            metadata.ino()
                        ),
                    );
                    return false;
                }
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Matched executable identity '{}' from identity '{}'",
                        exe_path, self.name
                    ),
                );
            }
            #[cfg(windows)]
            {
                let process_path_buf: PathBuf = exe_path.into();
                if process_path_buf == claims.processFullPath {
                    logger.write(
                        LoggerLevel::Trace,
                        format!(
                            "Matched process full path '{}' from identity '{}'",
                            exe_path, self.name
                        ),
                    );
                } else {
                    logger.write(
                        LoggerLevel::Trace,
                        format!(
                            "Not matched process full path '{}' from identity '{}'",
                            exe_path, self.name
                        ),
                    );
                    return false;
                }
            }
        }
        if let Some(ref group_name) = self.groupName {
            let mut matched = false;
            for claims_user_group_name in &claims.userGroups {
                if claims_user_group_name == group_name {
                    logger.write(
                        LoggerLevel::Trace,
                        format!(
                            "Matched user group name '{}' from identity '{}'",
                            group_name, self.name
                        ),
                    );
                    matched = true;
                    break;
                }
            }
            if !matched {
                logger.write(
                    LoggerLevel::Trace,
                    format!(
                        "Not matched user group name '{}' from identity '{}'",
                        group_name, self.name
                    ),
                );
                return false;
            }
        }

        true
    }
}

impl Clone for RoleAssignment {
    fn clone(&self) -> Self {
        RoleAssignment {
            role: self.role.to_string(),
            identities: self.identities.clone(),
        }
    }
}

impl KeyStatus {
    fn validate(&self) -> Result<bool> {
        let mut validate_message = String::new();
        let mut validate_result = true;

        // validate authorizationScheme
        let authorization_scheme = self.authorizationScheme.to_string();
        if authorization_scheme != hyper_client::AUTHORIZATION_SCHEME {
            validate_message.push_str("authorizationScheme must be 'Azure-HMAC-SHA256'; ");
        }

        // validate
        let key_delivery_method = self.keyDeliveryMethod.to_string();
        if key_delivery_method != constants::KEY_DELIVERY_METHOD_HTTP
            && key_delivery_method != constants::KEY_DELIVERY_METHOD_VTPM
        {
            validate_message.push_str(&format!(
                "keyDeliveryMethod '{key_delivery_method}' is invalid; "
            ));
        }

        if self.secureChannelEnabled.is_none() && self.secureChannelState.is_none() {
            validate_message.push_str(
                format!(
                    "Both secureChannelEnabled and secureChannelState are missing in version: {}",
                    self.version.as_str()
                )
                .as_str(),
            );
            validate_result = false;
        }

        // validate secureChannelState, it has to be Disabled, Wireserver or wireserverandImds
        match &self.secureChannelState {
            Some(s) => {
                let state = s.to_lowercase();
                if state != super::DISABLE_STATE
                    && state != super::MUST_SIG_WIRESERVER
                    && state != super::MUST_SIG_WIRESERVER_IMDS
                {
                    validate_message
                        .push_str(&format!("secureChannelState '{state}' is invalid; "));
                    validate_result = false;
                }
            }
            None => {
                if self.version == "1.0" {
                    validate_message.push_str("secureChannelState is missing in version: 1.0");
                    validate_result = false;
                }
            }
        }

        if self.secureChannelEnabled.is_none() && self.version == "2.0" {
            validate_message.push_str("secureChannelEnabled is missing in version: 2.0");
            validate_result = false;
        }

        if !validate_result {
            return Err(Error::Key(KeyErrorType::KeyStatusValidation(
                validate_message,
            )));
        }

        Ok(validate_result)
    }

    pub fn get_secure_channel_state(&self) -> String {
        if self.version == "2.0" {
            match &self.secureChannelEnabled {
                Some(s) => {
                    if *s {
                        // need read details from authorizationRules
                        let wireserver;
                        let imds;
                        let hostga;
                        match &self.authorizationRules {
                            Some(rules) => {
                                match &rules.wireserver {
                                    Some(item) => {
                                        let mode = item.mode.to_lowercase();
                                        if mode == ENFORCE_MODE {
                                            wireserver = "WireServer Enforce";
                                        } else if mode == AUDIT_MODE {
                                            wireserver = "WireServer Audit";
                                        } else {
                                            wireserver = "WireServer Disabled";
                                        }
                                    }
                                    None => wireserver = "WireServer Disabled",
                                };

                                match &rules.imds {
                                    Some(item) => {
                                        let mode = item.mode.to_lowercase();
                                        if mode == ENFORCE_MODE {
                                            imds = " IMDS Enforce";
                                        } else if mode == AUDIT_MODE {
                                            imds = " IMDS Audit";
                                        } else {
                                            imds = " IMDS Disabled";
                                        }
                                    }
                                    None => imds = " IMDS Disabled",
                                };

                                // short-term: HostGA uses wireserver mode
                                // long-term: TBD
                                match &rules.wireserver {
                                    Some(item) => {
                                        let mode = item.mode.to_lowercase();
                                        if mode == ENFORCE_MODE {
                                            hostga = "HostGA Enforce";
                                        } else if mode == AUDIT_MODE {
                                            hostga = "HostGA Audit";
                                        } else {
                                            hostga = "HostGA Disabled";
                                        }
                                    }
                                    None => hostga = "HostGA Disabled",
                                };
                            }
                            None => return super::DISABLE_STATE.to_string(),
                        }

                        format!("{wireserver} - {imds} - {hostga}")
                    } else {
                        super::DISABLE_STATE.to_string()
                    }
                }
                None => super::DISABLE_STATE.to_string(),
            }
        } else {
            // version 1.0
            match &self.secureChannelState {
                Some(s) => s.to_lowercase(),
                None => super::DISABLE_STATE.to_string(),
            }
        }
    }

    pub fn get_wireserver_rule_id(&self) -> String {
        match self.get_wireserver_rules() {
            Some(item) => item.id.to_string(),
            None => String::new(),
        }
    }

    pub fn get_imds_rule_id(&self) -> String {
        match self.get_imds_rules() {
            Some(item) => item.id.to_string(),
            None => String::new(),
        }
    }

    pub fn get_hostga_rule_id(&self) -> String {
        match self.get_hostga_rules() {
            Some(item) => item.id.to_string(),
            None => String::new(),
        }
    }

    pub fn get_wireserver_rules(&self) -> Option<AuthorizationItem> {
        match &self.authorizationRules {
            Some(rules) => rules.wireserver.clone(),
            None => None,
        }
    }

    pub fn get_imds_rules(&self) -> Option<AuthorizationItem> {
        match &self.authorizationRules {
            Some(rules) => rules.imds.clone(),
            None => None,
        }
    }

    pub fn get_hostga_rules(&self) -> Option<AuthorizationItem> {
        // match &self.authorizationRules {
        //     Some(rules) => rules.hostga.clone(),
        //     None => None,
        // }

        // short-term: HostGA uses wireserver rules
        // long-term: TBD
        self.get_wireserver_rules()
    }

    pub fn get_wire_server_mode(&self) -> String {
        if self.version == "2.0" {
            match &self.authorizationRules {
                Some(rules) => match &rules.wireserver {
                    Some(item) => item.mode.to_lowercase(),
                    None => DISABLED_MODE.to_string(),
                },
                None => DISABLED_MODE.to_string(),
            }
        } else {
            // in older version: secureChannelState indicates what endpoints have secure channel protections enabled.
            // One of Disabled, Audit, Wireserver, WireserverAndImds.
            let state = match &self.secureChannelState {
                Some(s) => s.to_lowercase(),
                None => DISABLED_MODE.to_string(),
            };
            if state == "wireserver" || state == "wireserverandimds" {
                ENFORCE_MODE.to_string()
            } else if state == "audit" {
                AUDIT_MODE.to_string()
            } else {
                DISABLED_MODE.to_string()
            }
        }
    }

    pub fn get_imds_mode(&self) -> String {
        if self.version == "2.0" {
            match &self.authorizationRules {
                Some(rules) => match &rules.imds {
                    Some(item) => item.mode.to_lowercase(),
                    None => DISABLED_MODE.to_string(),
                },
                None => DISABLED_MODE.to_string(),
            }
        } else {
            // in older version: secureChannelState indicates what endpoints have secure channel protections enabled.
            // One of Disabled, Audit, Wireserver, WireserverAndImds.
            let state = match &self.secureChannelState {
                Some(s) => s.to_lowercase(),
                None => DISABLED_MODE.to_string(),
            };

            if state == DISABLED_MODE {
                DISABLED_MODE.to_string()
            } else if state == "wireserverandimds" {
                ENFORCE_MODE.to_string()
            } else {
                // audit mode when secureChannelState is audit or wireserver,
                // because in both cases IMDS has some level of protection, just not enforce.
                AUDIT_MODE.to_string()
            }
        }
    }

    pub fn get_hostga_mode(&self) -> String {
        // match self.get_hostga_rules() {
        //     Some(item) => item.mode.to_lowercase(),
        //     None => "disabled".to_string(),
        // }

        // short-term: HostGA uses wireserver mode
        self.get_wire_server_mode()
    }
}

impl Display for KeyStatus {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f,
            "authorizationScheme: {}, keyDeliveryMethod: {}, keyGuid: {}, secureChannelState: {}, version: {}, WireServerMode: {}, IMDSMode: {}",
            self.authorizationScheme,
            self.keyDeliveryMethod,
            match &self.keyGuid {
                Some(s) => s.to_string(),
                None => "None".to_string(),
            },
            self.get_secure_channel_state(),
            self.version,
            self.get_wire_server_mode(),
            self.get_imds_mode())
    }
}

#[derive(Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct Key {
    // The authorization scheme;
    // defines what the scheme is along with what algorithms will be used.
    // Only Azure-HMAC-SHA256 exists in V1.
    authorizationScheme: String,
    // An integer representing the incarnation of the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incarnationId: Option<u32>,
    // Unique ID of the key
    pub guid: String,
    // An ISO 8601 UTC timestamp of when the key was provisioned by wire server
    issued: String,
    // Hex encoded 256-bit key. This key is used for generating HMAC signatures.
    pub key: String,
}

impl Key {
    // create a default empty Key
    pub fn empty() -> Self {
        Key {
            authorizationScheme: hyper_client::AUTHORIZATION_SCHEME.to_string(),
            incarnationId: None,
            guid: "00000000-0000-0000-0000-000000000000".to_string(),
            issued: String::new(),
            key: String::new(),
        }
    }
}

impl Clone for Key {
    fn clone(&self) -> Self {
        Key {
            authorizationScheme: self.authorizationScheme.to_string(),
            guid: self.guid.to_string(),
            incarnationId: self.incarnationId,
            issued: self.issued.to_string(),
            key: self.key.to_string(),
        }
    }
}

enum KeyAction {
    Acquire,
    Attest,
}

impl Display for KeyAction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match *self {
            KeyAction::Acquire => write!(f, "acquire"),
            KeyAction::Attest => write!(f, "attest"),
        }
    }
}

#[derive(Default)]
pub(crate) struct RuleIdDescriptor {
    pub(crate) logical_id: String,
    pub(crate) use_local_file_rules: bool,
    pub(crate) enable_soft_audit: bool,
    pub(crate) local_proxy_port: Option<u16>,
}

impl RuleIdDescriptor {
    pub(crate) fn is_empty(&self) -> bool {
        self.logical_id.is_empty()
    }

    pub(crate) fn display_id(&self) -> String {
        if self.logical_id.is_empty() {
            "unknown".to_string()
        } else {
            let mut display_id = format!(
                "{}-useLocalFileRules-{}",
                self.logical_id, self.use_local_file_rules
            );
            if self.enable_soft_audit {
                display_id.push_str("-enableSoftAudit-true");
            }
            if let Some(local_proxy_port) = self.local_proxy_port {
                display_id.push_str(&format!("-localProxyPort-{local_proxy_port}"));
            }
            display_id
        }
    }
}

#[derive(Deserialize)]
#[allow(non_snake_case)]
pub(crate) struct EncodedRuleId {
    #[serde(default)]
    pub(crate) id: String,
    #[serde(default)]
    pub(crate) useLocalFileRules: bool,
    #[serde(default)]
    pub(crate) enableSoftAudit: bool,
    #[serde(default)]
    pub(crate) localProxyPort: Option<u16>,
}

/// Parse the rule ID descriptor from the raw rule ID string.
/// The raw rule ID can be either a plain logical ID or
/// a base64-encoded JSON string containing the logical ID and whether to use local file rules.
pub(crate) fn parse_rule_id_descriptor(raw_rule_id: Option<&str>) -> RuleIdDescriptor {
    let raw_rule_id = raw_rule_id.unwrap_or_default().trim();
    if raw_rule_id.is_empty() {
        return RuleIdDescriptor::default();
    }

    if let Ok(decoded) = general_purpose::STANDARD.decode(raw_rule_id) {
        if let Ok(contract) = serde_json::from_slice::<EncodedRuleId>(&decoded) {
            return RuleIdDescriptor {
                logical_id: contract.id,
                use_local_file_rules: contract.useLocalFileRules,
                enable_soft_audit: contract.enableSoftAudit,
                // Normalize localProxyPort 0 as None to use the default port.
                // Binding localhost:0 selects an ephemeral port.
                // The coordinator still records zero and programs redirects to zero accordingly.
                // GPA service needs a determined local proxy port; or it may take the port needed by other guest services.
                local_proxy_port: contract.localProxyPort.filter(|port| *port != 0),
            };
        }
    }

    // If parsing fails, treat the raw rule ID as the logical ID and do not use local file rules.
    RuleIdDescriptor {
        logical_id: raw_rule_id.to_string(),
        use_local_file_rules: false,
        enable_soft_audit: false,
        local_proxy_port: None,
    }
}

const STATUS_URL: &str = "/secure-channel/status";
const KEY_URL: &str = "/secure-channel/key";
const HOST_DATE_TIME_DRIFT_MAX_AGE: Duration = Duration::from_secs(60 * 15);

/// Get the current status of the key from the secure channel.
/// This function will perform a single GET request to the secure channel status endpoint.
/// If the host time sync is stale, it will sync the host time from the response headers.
pub async fn get_status(host: &str, port: u16) -> Result<KeyStatus> {
    let endpoint = hyper_client::HostEndpoint::new(host, port, STATUS_URL);
    let mut headers = HashMap::new();
    headers.insert(
        hyper_client::METADATA_HEADER.to_string(),
        "True ".to_string(),
    );

    let request = hyper_client::build_request(Method::GET, &endpoint, &headers, None, None, None)?;

    let response = hyper_client::send_request(
        &endpoint.host,
        endpoint.port,
        request,
        logger::write_warning,
    )
    .await?;

    if !response.status().is_success() {
        return Err(Error::Hyper(
            proxy_agent_shared::error::HyperErrorType::ServerError(
                endpoint.to_string(),
                response.status(),
            ),
        ));
    }

    if proxy_agent_shared::misc_helpers::host_time_sync_is_stale(HOST_DATE_TIME_DRIFT_MAX_AGE) {
        let host_time_synced = hyper_client::sync_host_time_from_headers(response.headers());
        logger::write(format!("Host time synced: {host_time_synced}"));
    }

    let status: KeyStatus = hyper_client::read_response_body(response).await?;
    status.validate()?;

    Ok(status)
}

pub async fn acquire_key(host: &str, port: u16) -> Result<Key> {
    let endpoint = hyper_client::HostEndpoint::new(host, port, KEY_URL);
    let mut headers = HashMap::new();
    headers.insert(
        hyper_client::METADATA_HEADER.to_string(),
        "True ".to_string(),
    );
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    let body = r#"{"authorizationScheme": "Azure-HMAC-SHA256"}"#.to_string();
    let request = hyper_client::build_request(
        hyper::Method::POST,
        &endpoint,
        &headers,
        Some(body.as_bytes()),
        None,
        None,
    )?;

    let response = hyper_client::send_request(
        &endpoint.host,
        endpoint.port,
        request,
        logger::write_warning,
    )
    .await
    .map_err(|e| {
        Error::Key(KeyErrorType::SendKeyRequest(
            format!("{}", KeyAction::Acquire),
            e.to_string(),
        ))
    })?;

    if response.status() != StatusCode::OK {
        return Err(Error::Key(KeyErrorType::KeyResponse(
            format!("{}", KeyAction::Acquire),
            response.status(),
        )));
    }
    hyper_client::read_response_body(response)
        .await
        .map_err(Error::ProxyAgentSharedError)
}

pub async fn attest_key(host: &str, port: u16, key: &Key) -> Result<()> {
    // secure-channel/key/{key_guid}/key-attestation
    let path = format!("{}/{}/key-attestation", KEY_URL, key.guid);
    let endpoint = hyper_client::HostEndpoint::new(host, port, &path);
    let mut headers = HashMap::new();
    headers.insert(
        hyper_client::METADATA_HEADER.to_string(),
        "True ".to_string(),
    );
    let request = hyper_client::build_request(
        Method::POST,
        &endpoint,
        &headers,
        None,
        Some(key.guid.to_string()),
        Some(key.key.to_string()),
    )?;

    let response = hyper_client::send_request(
        &endpoint.host,
        endpoint.port,
        request,
        logger::write_warning,
    )
    .await
    .map_err(|e| {
        Error::Key(KeyErrorType::SendKeyRequest(
            format!("{}", KeyAction::Attest),
            e.to_string(),
        ))
    })?;

    if response.status() != StatusCode::OK {
        return Err(Error::Key(KeyErrorType::KeyResponse(
            format!("{}", KeyAction::Attest),
            response.status(),
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::ffi::OsString;
    #[cfg(not(windows))]
    use std::os::unix::ffi::OsStringExt;
    #[cfg(windows)]
    use std::os::windows::ffi::OsStringExt;

    use super::Key;
    use super::KeyStatus;
    use crate::key_keeper::key::parse_rule_id_descriptor;
    use crate::key_keeper::key::Identity;
    use crate::key_keeper::key::Privilege;
    use crate::proxy::proxy_connection::ConnectionLogger;
    use base64::engine::general_purpose;
    use base64::Engine;
    use hyper::Uri;
    use proxy_agent_shared::hyper_client;
    use serde_json::json;

    #[test]
    fn key_status_v1_test() {
        let status_response_v1 = r#"{
            "authorizationScheme": "Azure-HMAC-SHA256",
            "keyDeliveryMethod": "http",
            "keyGuid": null,
            "requiredClaimsHeaderPairs": null,
            "secureChannelState": "Wireserver",
            "version": "1.0"
        }"#;

        let status_v1: KeyStatus = serde_json::from_str(status_response_v1).unwrap();
        assert_eq!(
            hyper_client::AUTHORIZATION_SCHEME,
            status_v1.authorizationScheme,
            "authorizationScheme mismatch"
        );
        assert_eq!(
            "http", status_v1.keyDeliveryMethod,
            "keyDeliveryMethod mismatch"
        );
        assert_eq!(None, status_v1.keyGuid, "keyGuid must be None");
        assert_eq!(
            None, status_v1.requiredClaimsHeaderPairs,
            "requiredClaimsHeaderPairs must be None"
        );
        assert_eq!(
            Some("Wireserver".to_string()),
            status_v1.secureChannelState,
            "secureChannelState mismatch"
        );
        assert!(
            status_v1.keyIncarnationId.is_none(),
            "keyIncarnationId must be None"
        );
        assert_eq!("1.0".to_string(), status_v1.version, "version 1.0 mismatch");
        assert!(
            status_v1.validate().unwrap(),
            "Key status validation must be true"
        );
        assert!(
            status_v1.secureChannelEnabled.is_none(),
            "secureChannelEnabled must be None in version 1.0"
        );
        assert_eq!(
            "",
            status_v1.get_imds_rule_id(),
            "IMDS rule id must be empty"
        );
        assert_eq!(
            "",
            status_v1.get_wireserver_rule_id(),
            "WireServer rule id must be empty"
        );
        assert_eq!(
            status_v1.get_wire_server_mode(),
            "enforce",
            "WireServer mode mismatch"
        );
        assert_eq!(status_v1.get_imds_mode(), "audit", "IMDS mode mismatch");

        // Test the case when secureChannelState is Disabled, both WireServer and IMDS should be in disabled mode.
        let status_response_v1 = r#"{
            "authorizationScheme": "Azure-HMAC-SHA256",
            "keyDeliveryMethod": "http",
            "keyGuid": null,
            "requiredClaimsHeaderPairs": null,
            "secureChannelState": "Disabled",
            "version": "1.0"
        }"#;
        let status_v1: KeyStatus = serde_json::from_str(status_response_v1).unwrap();
        assert_eq!(
            super::DISABLED_MODE.to_string(),
            status_v1.get_wire_server_mode(),
            "WireServer mode mismatch when secureChannelState is Disabled"
        );
        assert_eq!(
            super::DISABLED_MODE.to_string(),
            status_v1.get_imds_mode(),
            "IMDS mode mismatch when secureChannelState is Disabled"
        );
    }

    #[test]
    fn key_status_v2_test() {
        let status_response = r#"{"authorizationRules":null,"authorizationScheme":"Azure-HMAC-SHA256","keyDeliveryMethod":"http","keyGuid":null,"keyIncarnationId":null,"requiredClaimsHeaderPairs":[],"secureChannelEnabled":false,"version":"2.0"}"#;
        let status: KeyStatus = serde_json::from_str(status_response).unwrap();
        assert_eq!(
            "disabled",
            status.get_wire_server_mode(),
            "WireServer mode mismatch when secureChannelEnabled is false"
        );
        assert_eq!(
            "disabled",
            status.get_imds_mode(),
            "IMDS mode mismatch when secureChannelEnabled is false"
        );

        let status_response = r#"{
            "authorizationScheme": "Azure-HMAC-SHA256",
            "keyDeliveryMethod": "http",
            "keyGuid": null,
            "requiredClaimsHeaderPairs": null,
            "secureChannelEnabled": true,
            "version": "2.0",
            "authorizationRules": {
                "imds": {
                    "defaultAccess": "allow",
                    "mode": "enforce",
                    "id": "sigid",
                    "rules": {
                        "privileges": [
                            {
                                "name": "test",
                                "path": "/test"
                            },
                            {
                                "name": "test1",
                                "path": "/test1"
                            }
                        ],
                        "roles": [
                            {
                                "name": "test",
                                "privileges": [
                                    "test",
                                    "test1"
                                ]
                            }
                        ],
                        "identities": [
                            {
                                "name": "test",
                                "userName": "test",
                                "groupName": "test",
                                "exePath": "test",
                                "processName": "test"
                            }
                        ],
                        "roleAssignments": [
                            {
                                "role": "test",
                                "identities": [
                                    "test",
                                    "test1"
                                ]
                            }
                        ]
                    }
                },
                "wireserver": {
                    "defaultAccess": "deny",
                    "mode": "enforce",
                    "id": "sigid",
                    "rules": {
                        "privileges": [
                            {
                                "name": "test",
                                "path": "/test",
                                "queryParameters": {
                                    "key1": "value1",
                                    "key2": "value2"
                                }
                            },
                            {
                                "name": "test1",
                                "path": "/test1",
                                "queryParameters": {
                                    "key1": "value1",
                                    "key2": "value2"
                                }
                            }
                        ],
                        "roles": [
                            {
                                "name": "test",
                                "privileges": [
                                    "test",
                                    "test1"
                                ]
                            },
                            {
                                "name": "test1",
                                "privileges": [
                                    "test",
                                    "test1"
                                ]
                            }
                        ],
                        "identities": [
                            {
                                "name": "test",
                                "userName": "test",
                                "groupName": "test",
                                "exePath": "test",
                                "processName": "test"
                            },
                            {
                                "name": "test1",
                                "userName": "test1",
                                "groupName": "test1",
                                "exePath": "test1",
                                "processName": "test1"
                            }
                        ],
                        "roleAssignments": [
                            {
                                "role": "test",
                                "identities": [
                                    "test",
                                    "test1"
                                ]
                            },
                            {
                                "role": "test1",
                                "identities": [
                                    "test",
                                    "test1"
                                ]
                            }
                        ]
                    }
                },
                "hostga": {
                    "defaultAccess": "allow",
                    "mode": "enforce",
                    "id": "sigid",
                    "rules": {
                        "privileges": [
                            {
                                "name": "test",
                                "path": "/test",
                                "queryParameters": {
                                    "key1": "value1",
                                    "key2": "value2"
                                }
                            },
                            {
                                "name": "test2",
                                "path": "/test2",
                                "queryParameters": {
                                    "key1": "value3",
                                    "key2": "value4"
                                }
                            }
                        ],
                        "roles": [
                            {
                                "name": "test3",
                                "privileges": [
                                    "test1",
                                    "test2"
                                ]
                            },
                            {
                                "name": "test6",
                                "privileges": [
                                    "test4",
                                    "test5"
                                ]
                            }
                        ],
                        "identities": [
                            {
                                "name": "test",
                                "userName": "test",
                                "groupName": "test",
                                "exePath": "test",
                                "processName": "test"
                            },
                            {
                                "name": "test1",
                                "userName": "test1",
                                "groupName": "test1",
                                "exePath": "test1",
                                "processName": "test1"
                            }
                        ],
                        "roleAssignments": [
                            {
                                "role": "test4",
                                "identities": [
                                    "test",
                                    "test1"
                                ]
                            },
                            {
                                "role": "test5",
                                "identities": [
                                    "test",
                                    "test1"
                                ]
                            }
                        ]
                    }
                }
            }
        }"#;

        let status: KeyStatus = serde_json::from_str(status_response).unwrap();
        assert_eq!(
            hyper_client::AUTHORIZATION_SCHEME,
            status.authorizationScheme,
            "authorizationScheme mismatch"
        );
        assert_eq!(
            "http", status.keyDeliveryMethod,
            "keyDeliveryMethod mismatch"
        );
        assert_eq!("2.0".to_string(), status.version, "version 2.0 mismatch");
        assert!(
            status.validate().unwrap(),
            "Key status validation must be true"
        );
        assert!(
            status.secureChannelEnabled.is_some(),
            "secureChannelEnabled must have value in version 2.0"
        );
        assert!(
            status.secureChannelState.is_none(),
            "secureChannelState must be None in version 2.0"
        );

        // validate IMDS rules
        let imds_rules = status.get_imds_rules().unwrap();
        assert_eq!("allow", imds_rules.defaultAccess, "defaultAccess mismatch");
        assert_eq!("sigid", status.get_imds_rule_id(), "IMDS rule id mismatch");
        assert_eq!("enforce", status.get_imds_mode(), "IMDS mode mismatch");

        // validate WireServer rules
        let wireserver_rules = status.get_wireserver_rules().unwrap();
        assert_eq!(
            "deny", wireserver_rules.defaultAccess,
            "defaultAccess mismatch"
        );
        assert_eq!(
            "sigid",
            status.get_wireserver_rule_id(),
            "WireServer rule id mismatch"
        );
        assert_eq!(
            "enforce",
            status.get_wire_server_mode(),
            "WireServer mode mismatch"
        );

        // validate WireServer rule details
        let first_privilege = &wireserver_rules
            .rules
            .as_ref()
            .unwrap()
            .privileges
            .as_ref()
            .unwrap()[0];
        assert_eq!("test", first_privilege.name, "privilege name mismatch");
        assert_eq!("/test", first_privilege.path, "privilege path mismatch");
        assert_eq!(
            "value1",
            first_privilege.queryParameters.as_ref().unwrap()["key1"],
            "privilege queryParameters mismatch"
        );
        assert_eq!(
            "value2",
            first_privilege.queryParameters.as_ref().unwrap()["key2"],
            "privilege queryParameters mismatch"
        );
        let second_privilege = &wireserver_rules
            .rules
            .as_ref()
            .unwrap()
            .privileges
            .as_ref()
            .unwrap()[1];
        assert_eq!(
            "test1", second_privilege.name,
            "second privilege name mismatch"
        );
        assert_eq!(
            "/test1", second_privilege.path,
            "second privilege path mismatch"
        );
        assert_eq!(
            "value1",
            second_privilege.queryParameters.as_ref().unwrap()["key1"],
            "second privilege queryParameters mismatch"
        );
        assert_eq!(
            "value2",
            second_privilege.queryParameters.as_ref().unwrap()["key2"],
            "second privilege queryParameters mismatch"
        );
        let first_role = &wireserver_rules
            .rules
            .as_ref()
            .unwrap()
            .roles
            .as_ref()
            .unwrap()[0];
        assert_eq!("test", first_role.name, "role name mismatch");
        assert_eq!("test", first_role.privileges[0], "role privilege mismatch");
        assert_eq!("test1", first_role.privileges[1], "role privilege mismatch");
        let first_identity = &wireserver_rules
            .rules
            .as_ref()
            .unwrap()
            .identities
            .as_ref()
            .unwrap()[0];
        assert_eq!("test", first_identity.name, "identity name mismatch");
        assert_eq!(
            "test",
            first_identity.userName.as_ref().unwrap(),
            "identity userName mismatch"
        );
        assert_eq!(
            "test",
            first_identity.groupName.as_ref().unwrap(),
            "identity groupName mismatch"
        );
        assert_eq!(
            "test",
            first_identity.exePath.as_ref().unwrap(),
            "identity exePath mismatch"
        );
        assert_eq!(
            "test",
            first_identity.processName.as_ref().unwrap(),
            "identity processName mismatch"
        );
        let first_role_assignment = &wireserver_rules
            .rules
            .as_ref()
            .unwrap()
            .roleAssignments
            .as_ref()
            .unwrap()[0];
        assert_eq!(
            "test", first_role_assignment.role,
            "roleAssignment role mismatch"
        );
        assert_eq!(
            "test", first_role_assignment.identities[0],
            "roleAssignment identities mismatch"
        );

        // Validate HostGA rules to match WireServer rules
        let hostga_rules = status.get_hostga_rules().unwrap();
        assert_eq!(
            wireserver_rules.defaultAccess, hostga_rules.defaultAccess,
            "hostga_rules defaultAccess mismatch"
        );
        assert_eq!(
            status.get_wireserver_rule_id(),
            status.get_hostga_rule_id(),
            "HostGA rule id mismatch"
        );
        assert_eq!(
            status.get_wire_server_mode(),
            status.get_hostga_mode(),
            "HostGA mode mismatch"
        );

        /***
        *
        * Validate HostGA rule details in future when HostGA has independent rules

           // Validate HostGA rule details
           // Retrieve and validate second privilege for HostGA
           let privilege = &hostga_rules
               .rules
               .as_ref()
               .unwrap()
               .privileges
               .as_ref()
               .unwrap()[1];

           assert_eq!("test2", privilege.name, "privilege name mismatch");
           assert_eq!("/test2", privilege.path, "privilege path mismatch");

           assert_eq!(
               "value3",
               privilege.queryParameters.as_ref().unwrap()["key1"],
               "privilege queryParameters mismatch"
           );
           assert_eq!(
               "value4",
               privilege.queryParameters.as_ref().unwrap()["key2"],
               "privilege queryParameters mismatch"
           );

           // Retrieve and validate second role for HostGA
           let role = &hostga_rules.rules.as_ref().unwrap().roles.as_ref().unwrap()[1];
           assert_eq!("test6", role.name, "role name mismatch");
           assert_eq!("test4", role.privileges[0], "role privilege mismatch");
           assert_eq!("test5", role.privileges[1], "role privilege mismatch");

           // Retrieve and validate first identity for HostGA
           let identity = &hostga_rules
               .rules
               .as_ref()
               .unwrap()
               .identities
               .as_ref()
               .unwrap()[0];
           assert_eq!("test", identity.name, "identity name mismatch");
           assert_eq!(
               "test",
               identity.userName.as_ref().unwrap(),
               "identity userName mismatch"
           );
           assert_eq!(
               "test",
               identity.groupName.as_ref().unwrap(),
               "identity groupName mismatch"
           );
           assert_eq!(
               "test",
               identity.exePath.as_ref().unwrap(),
               "identity exePath mismatch"
           );
           assert_eq!(
               "test",
               identity.processName.as_ref().unwrap(),
               "identity processName mismatch"
           );

           // Retrieve and validate first role assignment for HostGA
           let role_assignment = &hostga_rules
               .rules
               .as_ref()
               .unwrap()
               .roleAssignments
               .as_ref()
               .unwrap()[0];
           assert_eq!(
               "test4", role_assignment.role,
               "roleAssignment role mismatch"
           );
           assert_eq!(
               "test", role_assignment.identities[0],
               "roleAssignment identities mismatch"
           );
        *
        */
    }

    #[test]
    fn key_test() {
        let key_response = r#"{
            "authorizationScheme": "Azure-HMAC-SHA256",        
            "guid": "9cf81e97-0316-4ad3-94a7-8ccbdee8ccbf",   
            "incarnationId": 1,     
            "issued": "2021-05-05T 12:00:00Z",        
            "key": "4A404E635266556A586E3272357538782F413F4428472B4B6250645367566B59"        
        }"#;

        let key: Key = serde_json::from_str(key_response).unwrap();
        assert_eq!(
            hyper_client::AUTHORIZATION_SCHEME.to_string(),
            key.authorizationScheme,
            "authorizationScheme mismatch"
        );
        assert_eq!(
            "9cf81e97-0316-4ad3-94a7-8ccbdee8ccbf".to_string(),
            key.guid,
            "guid mismatch"
        );
        assert_eq!(Some(1), key.incarnationId, "incarnationId mismatch");
        assert_eq!(
            "2021-05-05T 12:00:00Z".to_string(),
            key.issued,
            "issued mismatch"
        );
        assert_eq!(
            "4A404E635266556A586E3272357538782F413F4428472B4B6250645367566B59".to_string(),
            key.key,
            "key mismatch"
        );
    }

    #[test]
    fn test_privilege_single_dot_path_matching() {
        for (path, expected) in [
            ("/a/.", "/a/"),
            ("/a/./.", "/a/"),
            ("/a//./b", "/a//b"),
            ("/a/./ /b", "/a/ /b"),
            ("/a/../b", "/a/../b"),
            ("/.well-known", "/.well-known"),
            (".", "."),
            ("./", "./"),
            ("./metadata", "./metadata"),
        ] {
            assert_eq!(super::normalize_dot_segments(path), expected);
        }

        let mut logger = ConnectionLogger::new(1, 1);
        let privilege = Privilege {
            name: "token".to_string(),
            path: "/metadata/identity/oauth2/token".to_string(),
            queryParameters: None,
        };
        for (path, expected) in [
            ("/metadata/identity/oauth2/token?", true),
            ("/metadata/identity/oauth2/./token?", true),
            ("/metadata/identity/oauth2/%2E/token", true),
            ("/metadata/identity/oauth2%2F.%2Ftoken", true),
            ("/metadata/identity/oauth2%2F%2e%2Ftoken", true),
            ("/metadata/./identity/oauth2/./token", true),
            ("/metadata/identity/oauth2\\.\\token", true),
            ("/metadata/identity/oauth2%5C.%5Ctoken", true),
            ("/metadata/identity/oauth2/token/.", true),
            ("/metadata/identity/oauth2/.token", false),
            ("/metadata/identity/oauth2/other/token", false),
            ("/metadata/identity/oauth2/tokenized", true),
            ("/metadata/identity/oauth2/token./", true),
            ("/metadata//identity/oauth2/./token", false),
            ("/metadata/identity/oauth2/./../token", false),
            ("/metadata/identity/oauth2/%252E/token", false),
        ] {
            let uri: Uri = format!("http://169.254.169.254{path}").parse().unwrap();
            let decoded = percent_encoding::percent_decode_str(uri.path())
                .decode_utf8_lossy()
                .to_lowercase();
            assert_eq!(
                privilege.is_match(&mut logger, &uri, &decoded),
                expected,
                "{path}"
            );
        }

        let dot_privilege = Privilege {
            name: "dot-token".to_string(),
            path: "/metadata/identity/./oauth2/token".to_string(),
            queryParameters: None,
        };
        for path in [
            "/metadata/identity/./oauth2/token",
            "/metadata/identity/oauth2/token",
            "/metadata/identity/oauth2/./token",
        ] {
            let uri: Uri = format!("http://169.254.169.254{path}").parse().unwrap();
            assert!(
                dot_privilege.is_match(&mut logger, &uri, uri.path()),
                "{path}"
            );
        }

        for relative in [".", "./"] {
            let relative_privilege = Privilege {
                name: "relative".to_string(),
                path: relative.to_string(),
                queryParameters: None,
            };
            for path in ["/", "/metadata", "*"] {
                let uri: Uri = path.parse().unwrap();
                assert!(
                    !relative_privilege.is_match(&mut logger, &uri, uri.path()),
                    "{relative} must not match {path}"
                );
            }
        }

        let path = "/metadata/identity/oauth2/./token";
        let uri: Uri = format!("http://169.254.169.254{path}").parse().unwrap();
        assert_eq!(
            uri.path(),
            path,
            "matching must not change the original URI"
        );

        let slash_sensitive = Privilege {
            name: "slash".to_string(),
            path: "/metadata/identity/oauth2/token/".to_string(),
            queryParameters: None,
        };
        for (path, expected) in [
            ("/metadata/identity/oauth2/token/.", true),
            ("/metadata/identity/oauth2/token", false),
            ("/metadata/identity/oauth2/token//.", true),
        ] {
            let uri: Uri = format!("http://169.254.169.254{path}").parse().unwrap();
            assert_eq!(
                slash_sensitive.is_match(&mut logger, &uri, uri.path()),
                expected,
                "{path}"
            );
        }
    }

    #[test]
    fn test_privilege_single_dot_keeps_query_separate() {
        let mut logger = ConnectionLogger::new(1, 1);
        let privilege = Privilege {
            name: "token".to_string(),
            path: "/metadata/identity/oauth2/token".to_string(),
            queryParameters: Some(HashMap::from([(
                "resource".to_string(),
                "https://example.test/a/../b".to_string(),
            )])),
        };
        for (path, expected) in [
            ("/metadata/identity/oauth2/./token?resource=https://example.test/a/../b", true),
            ("/metadata/identity/oauth2/./token%3Fresource=https://example.test/a/../b", true),
            ("/metadata/identity/oauth2/./token?resource=https://example.test/a/../b&resource=wrong", true),
            ("/metadata/identity/oauth2/./token?resource=wrong&resource=https://example.test/a/../b", false),
            ("/metadata/identity/oauth2/./token?resource=https://example.test/a/b", false),
            ("/metadata/identity/oauth2/./token%253Fresource=https://example.test/a/../b", false),
        ] {
            let uri: Uri = format!("http://169.254.169.254{path}").parse().unwrap();
            let decoded = percent_encoding::percent_decode_str(uri.path())
                .decode_utf8_lossy()
                .to_lowercase();
            assert_eq!(
                privilege.is_match(&mut logger, &uri, &decoded),
                expected,
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn test_privilege_is_match() {
        let mut logger = ConnectionLogger::new(1, 1);

        let privilege = r#"{
            "name": "test",
            "path": "/test",
            "queryParameters": {
                "key1": "value1",
                "key2": "value2"
            }
        }"#;
        let privilege: Privilege = serde_json::from_str(privilege).unwrap();
        let url: Uri = "http://localhost/test?key1=value1&key2=value2"
            .parse()
            .unwrap();
        assert!(
            privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "privilege should be matched"
        );

        let url = "http://localhost/test?key1=value1&key2=value3"
            .parse()
            .unwrap();
        assert!(
            !privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "privilege should not be matched"
        );

        let url = "http://localhost/test?key1=value1".parse().unwrap();
        assert!(
            !privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "privilege should not be matched"
        );

        let privilege1 = r#"{
            "name": "test",
            "path": "/test"        
        }"#;
        let privilege1: Privilege = serde_json::from_str(privilege1).unwrap();
        let url = "http://localhost/test?key1=value1&key2=value2"
            .parse()
            .unwrap();
        assert!(
            privilege1.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "privilege should be matched"
        );

        let privilege2 = r#"{
            "name": "test",
            "path": "/test",
            "queryParameters": {
                "key1": "",
                "key2": ""
            }
        }"#;
        let privilege2: Privilege = serde_json::from_str(privilege2).unwrap();
        let url = "http://localhost/test?key1=value1&key2=value2"
            .parse()
            .unwrap();
        assert!(
            !privilege2.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "privilege should not be matched"
        );

        // Test percent-encoded query key: key1 encoded as k%65y1 should still match
        let url: Uri = "http://localhost/test?k%65y1=value1&key2=value2"
            .parse()
            .unwrap();
        assert!(
            privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "percent-encoded query key should match"
        );

        // Test percent-encoded query value: value1 encoded as valu%651 should still match
        let url: Uri = "http://localhost/test?key1=valu%651&key2=value2"
            .parse()
            .unwrap();
        assert!(
            privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "percent-encoded query value should match"
        );

        // Test percent-encoded slash in query value: resource=https%3A%2F%2Fmanagement.azure.com%2F
        let privilege_with_resource = Privilege {
            name: "token".to_string(),
            path: "/metadata/identity/oauth2/token".to_string(),
            queryParameters: Some(HashMap::from([(
                "resource".to_string(),
                "https://management.azure.com/".to_string(),
            )])),
        };
        let url: Uri = "http://169.254.169.254/metadata/identity/oauth2/token?resource=https%3A%2F%2Fmanagement.azure.com%2F"
            .parse()
            .unwrap();
        assert!(
            privilege_with_resource.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "percent-encoded slashes/colons in query value should match decoded privilege"
        );

        // Test both key and value percent-encoded simultaneously
        let url: Uri = "http://localhost/test?k%65y1=valu%651&k%65y2=valu%652"
            .parse()
            .unwrap();
        assert!(
            privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "both percent-encoded key and value should match"
        );

        // Test encoded key that does NOT match should still fail
        let url: Uri = "http://localhost/test?k%65y1=value1&k%65y2=wrongvalue"
            .parse()
            .unwrap();
        assert!(
            !privilege.is_match(&mut logger, &url, &url.path().to_lowercase()),
            "percent-encoded key with wrong value should not match"
        );

        // Test encoded '?' (%3F) in path: IMDS decodes the full URL so the query params are real.
        // The caller (authorization_rules.rs) percent-decodes the path before passing it here,
        // so lowered_request_path will contain '?' from the decoded %3F.
        let url: Uri = "http://169.254.169.254/metadata/identity/oauth2/token%3Fresource=https%3A%2F%2Fmanagement.azure.com%2F"
            .parse()
            .unwrap();
        // Simulate what authorization_rules.rs does: percent-decode then lowercase
        let decoded_path = percent_encoding::percent_decode_str(url.path())
            .decode_utf8_lossy()
            .to_lowercase();
        assert!(
            privilege_with_resource.is_match(&mut logger, &url, &decoded_path),
            "encoded %3F query separator must be decoded and query params matched"
        );

        let url: Uri = "http://169.254.169.254/metadata\\identity/oauth2/token%3Fresource=https%3A%2F%2Fmanagement.azure.com%2F"
            .parse()
            .unwrap();
        // Simulate what authorization_rules.rs does: percent-decode then lowercase
        let decoded_path = percent_encoding::percent_decode_str(url.path())
            .decode_utf8_lossy()
            .to_lowercase();
        assert!(
            privilege_with_resource.is_match(&mut logger, &url, &decoded_path),
            "backslashes in the path should be normalized to forward slashes"
        );
        let url: Uri = "http://169.254.169.254/metadata%5Cidentity/oauth2/token%3Fresource=https%3A%2F%2Fmanagement.azure.com%2F"
            .parse()
            .unwrap();
        // Simulate what authorization_rules.rs does: percent-decode then lowercase
        let decoded_path = percent_encoding::percent_decode_str(url.path())
            .decode_utf8_lossy()
            .to_lowercase();
        assert!(
            privilege_with_resource.is_match(&mut logger, &url, &decoded_path),
            "percent-encoded backslashes (%5C) in the path should be normalized to forward slashes"
        );
    }

    #[tokio::test]
    async fn test_identity_is_match() {
        #[cfg(not(windows))]
        use std::os::unix::fs::MetadataExt;

        let mut logger = ConnectionLogger::new(1, 1);
        let current_exe = std::env::current_exe().unwrap();
        let current_exe_text = current_exe.to_string_lossy().to_string();
        #[cfg(not(windows))]
        let current_exe_metadata = std::fs::metadata(&current_exe).unwrap();

        let mut claims = super::Claims {
            userName: "test".to_string(),
            userGroups: vec!["test".to_string()],
            processName: OsString::from("test"),
            processCmdLine: "test".to_string(),
            userId: 0,
            processId: 0,
            clientIp: "00.000.000".to_string(),
            clientPort: 0, // doesn't matter for this test
            runAsElevated: true,
            processFullPath: current_exe,
            #[cfg(not(windows))]
            processExecutableDevice: crate::common::linux::kernel_dev_from_st_dev(
                current_exe_metadata.dev(),
            ),
            #[cfg(windows)]
            processExecutableDevice: 0,
            #[cfg(not(windows))]
            processExecutableInode: current_exe_metadata.ino(),
            #[cfg(windows)]
            processExecutableInode: 0,
            processExecutableIdentityValid: true,
        };

        let identity: Identity = serde_json::from_value(serde_json::json!({
            "name": "test",
            "userName": "test",
            "groupName": "test",
            "exePath": current_exe_text,
            "processName": "test"
        }))
        .unwrap();
        assert!(
            identity.is_match(&mut logger, &claims),
            "identity should be matched"
        );

        let identity1 = r#"{
            "name": "test",
            "userName": "test1",
            "groupName": "test",
            "exePath": "test",
            "processName": "test"
        }"#;
        let identity1: Identity = serde_json::from_str(identity1).unwrap();
        assert!(
            !identity1.is_match(&mut logger, &claims),
            "identity should not be matched"
        );

        // test userName
        let identity2 = r#"{
            "name": "test",
            "userName": "test1"
        }"#;
        let identity2: Identity = serde_json::from_str(identity2).unwrap();
        assert!(
            !identity2.is_match(&mut logger, &claims),
            "identity should not be matched"
        );

        let identity2 = r#"{
            "name": "test",
            "userName": "test"
        }"#;
        let identity2: Identity = serde_json::from_str(identity2).unwrap();
        assert!(
            identity2.is_match(&mut logger, &claims),
            "identity should be matched"
        );

        // test processName
        let identity3 = r#"{
            "name": "test",
            "processName": "test1"
        }"#;
        let identity3: Identity = serde_json::from_str(identity3).unwrap();
        assert!(
            !identity3.is_match(&mut logger, &claims),
            "identity should not be matched"
        );
        let identity3 = r#"{
            "name": "test",
            "processName": "Test"
        }"#;
        let identity3: Identity = serde_json::from_str(identity3).unwrap();
        assert!(
            !identity3.is_match(&mut logger, &claims),
            "identity should not be matched"
        );
        let identity3 = r#"{
            "name": "test",
            "processName": "test"
        }"#;
        let identity3: Identity = serde_json::from_str(identity3).unwrap();
        assert!(
            identity3.is_match(&mut logger, &claims),
            "identity should be matched"
        );

        // test exePath
        let identity4 = r#"{
            "name": "test",
            "exePath": "test1"
        }"#;
        let identity4: Identity = serde_json::from_str(identity4).unwrap();
        assert!(
            !identity4.is_match(&mut logger, &claims),
            "identity should not be matched"
        );
        let identity4 = r#"{
            "name": "test",
            "exePath": "TEST"
        }"#;
        let identity4: Identity = serde_json::from_str(identity4).unwrap();
        assert!(
            !identity4.is_match(&mut logger, &claims),
            "identity should not be matched"
        );
        let identity4: Identity = serde_json::from_value(serde_json::json!({
            "name": "test",
            "exePath": current_exe_text
        }))
        .unwrap();
        assert!(
            identity4.is_match(&mut logger, &claims),
            "identity should be matched"
        );
        #[cfg(not(windows))]
        {
            claims.processExecutableInode ^= 1;
            assert!(
                !identity4.is_match(&mut logger, &claims),
                "a spoofed path with a different kernel executable identity must not match"
            );
            claims.processExecutableInode ^= 1;
            claims.processExecutableIdentityValid = false;
            assert!(
                !identity4.is_match(&mut logger, &claims),
                "exePath identity must fail closed when kernel identity is unavailable"
            );
            claims.processExecutableIdentityValid = true;
        }

        // test groupName
        let identity5 = r#"{
            "name": "test",
            "groupName": "test1"
        }"#;
        let identity5: Identity = serde_json::from_str(identity5).unwrap();
        assert!(
            !identity5.is_match(&mut logger, &claims),
            "identity should not be matched"
        );
        let identity5 = r#"{
            "name": "test",
            "groupName": "test"
        }"#;
        let identity5: Identity = serde_json::from_str(identity5).unwrap();
        assert!(
            identity5.is_match(&mut logger, &claims),
            "identity should be matched"
        );

        // Test with non-UTF8 valid process name
        #[cfg(windows)]
        {
            let invalid_utf16_bytes: Vec<u16> = vec![0xD800]; // Lone surrogate (0xD800)
            claims.processName = OsString::from_wide(invalid_utf16_bytes.as_slice());
        }

        #[cfg(not(windows))]
        {
            let invalid_utf8_bytes: Vec<u8> = vec![0x80]; // Invalid UTF-8
            claims.processName = OsString::from_vec(invalid_utf8_bytes);
        }

        let process_name_lossy = claims.processName.to_string_lossy().to_string();
        let replacement_char = "�";

        let identity6 = json!({
            "name": "test",
            "processName": replacement_char
        });
        let identity6: Identity = serde_json::from_value(identity6).unwrap();
        assert!(
            !identity6.is_match(&mut logger, &claims),
            "identity should not be matched"
        );

        assert_eq!(
            replacement_char, process_name_lossy,
            "process name after lossy conversion should be equal to replacement char"
        );
    }

    #[test]
    fn parse_rule_id_descriptor_test() {
        let legacy = parse_rule_id_descriptor(Some("legacy-id"));
        assert_eq!(legacy.logical_id, "legacy-id");
        assert!(!legacy.use_local_file_rules);
        assert!(!legacy.enable_soft_audit);
        assert_eq!(legacy.local_proxy_port, None);

        let encoded = general_purpose::STANDARD
            .encode(r#"{"id":"sig-resource-id","useLocalFileRules":true,"enableSoftAudit":true,"localProxyPort":3080}"#);
        let descriptor = parse_rule_id_descriptor(Some(&encoded));
        assert_eq!(descriptor.logical_id, "sig-resource-id");
        assert!(descriptor.use_local_file_rules);
        assert!(descriptor.enable_soft_audit);
        assert_eq!(descriptor.local_proxy_port, Some(3080));
        assert_eq!(
            descriptor.display_id(),
            "sig-resource-id-useLocalFileRules-true-enableSoftAudit-true-localProxyPort-3080"
        );

        let malformed_base64 = parse_rule_id_descriptor(Some("not-valid-base64!"));
        assert_eq!(malformed_base64.logical_id, "not-valid-base64!");
        assert!(!malformed_base64.use_local_file_rules);
        assert!(!malformed_base64.enable_soft_audit);
        assert_eq!(malformed_base64.local_proxy_port, None);

        let malformed_json = general_purpose::STANDARD
            .encode(r#"{"id":"sig-resource-id","enableSoftAudit":"true"}"#);
        let malformed_json_descriptor = parse_rule_id_descriptor(Some(&malformed_json));
        assert_eq!(malformed_json_descriptor.logical_id, malformed_json);
        assert!(!malformed_json_descriptor.use_local_file_rules);
        assert!(!malformed_json_descriptor.enable_soft_audit);
        assert_eq!(malformed_json_descriptor.local_proxy_port, None);
    }
}
