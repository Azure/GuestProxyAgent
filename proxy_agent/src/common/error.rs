// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT

use http::{uri::InvalidUri, StatusCode};
use proxy_agent_shared::error::HyperErrorType;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("IO error: {0}: {1}")]
    Io(String, std::io::Error),

    #[error("Failed to reserve request body buffer: {0}")]
    BodyBufferReservation(#[source] std::collections::TryReserveError),

    #[error("{0}")]
    Hyper(HyperErrorType),

    #[error(transparent)]
    ProxyAgentSharedError(#[from] proxy_agent_shared::error::Error),

    #[error("Key error: {0}")]
    Key(KeyErrorType),

    #[error("Failed to parse URL {0} with error: {1}")]
    ParseUrl(String, String),

    #[error("acl_directory: {0} with error: {1}")]
    Acl(AclErrorType, u32),

    #[error("{0}")]
    Bpf(BpfErrorType),

    #[cfg(windows)]
    #[error("{0}")]
    WindowsApi(WindowsApiErrorType),

    #[error("{0} is invalid")]
    Invalid(String),

    #[cfg(windows)]
    #[error(transparent)]
    WindowsService(#[from] windows_service::Error),

    #[error("Failed to send '{0}' action response with error {1}")]
    SendError(String, String),

    #[error("Failed to receive '{0}' action response with error {1}")]
    RecvError(String, tokio::sync::oneshot::error::RecvError),

    #[error("{0}")]
    FindAuditEntryError(String),
}

#[derive(Debug, thiserror::Error)]
pub enum KeyErrorType {
    #[error("Key status validation failed with the error: {0}")]
    KeyStatusValidation(String),

    #[error("Failed to send {0} key with error: {1}")]
    SendKeyRequest(String, String),

    #[error("Failed to {0} key with status code: {1}")]
    KeyResponse(String, StatusCode),

    #[error("Failed to join {0} and {1} with error: {2}")]
    ParseKeyUrl(String, String, InvalidUri),

    #[error("Failed to check local key with error: {0}")]
    CheckLocalKey(String),

    #[error("Failed to get local key with error: {0}")]
    FetchLocalKey(String),

    #[error("Failed to store key locally with error: {0}")]
    StoreLocalKey(String),
}

#[derive(Debug, thiserror::Error)]
pub enum AclErrorType {
    #[error("Failed to get ACL object for folder '{0}'")]
    AclObject(String),

    #[error("Failed to get SID for '{0}'")]
    Sid(String),

    #[error("Failed to get ACL entries for folder '{0}'")]
    AclEntries(String),

    #[error("Failed to add entry for SID '{0}'")]
    AddEntry(String),
}

#[derive(Debug, thiserror::Error)]
pub enum BpfErrorType {
    #[error("Failed to lookup element '{1}' in BPF map '{0}'. {2}")]
    MapLookupElem(String, String, String),

    #[error("Failed to delete element '{1}' in BPF map '{0}'. {2}")]
    MapDeleteElem(String, String, String),

    #[error("Failed to retrieve file descriptor of the BPF map '{0}' with error: {1}")]
    MapFileDescriptor(String, String),

    #[error("Failed to get valid map '{0}' in BPF object with error: {1}")]
    GetBpfMap(String, String),

    #[error("Failed to get eBPF API: EbpfApi.dll is not loaded")]
    GetBpfApi,

    #[error("Failed to get BPF object: Object is not initialized")]
    NullBpfObject,

    #[error("Loading eBPF API from file path '{0}' failed with error: {1}")]
    LoadBpfApi(String, String),

    #[error("Opening BPF object from file path '{0}' failed with error: {1}")]
    OpenBpfObject(String, String),

    #[error("Loading BPF object from file path '{0}' failed with error: {1}")]
    LoadBpfObject(String, String),

    #[error("Loading BPF API function '{0}' failed with error: {1}")]
    LoadBpfApiFunction(String, String),

    #[error("Failed to load HashMap '{0}' with error: {1}")]
    LoadBpfMapHashMap(String, String),

    #[error("Failed to update HashMap '{0}' for '{1}' with error: {2}")]
    UpdateBpfMapHashMap(String, String, String),

    #[error("Failed to get program '{0}' with error: {1}")]
    GetBpfProgram(String, String),

    #[error("Failed to load program '{0}' with error: {1}")]
    LoadBpfProgram(String, String),

    #[error("Failed to attach program '{0}' with error: {1}")]
    AttachBpfProgram(String, String),

    #[error("Failed to close BPF object: {0}")]
    CloseBpfObject(String),

    #[error("Failed to convert program to '{0}' with error: {1}")]
    ConvertBpfProgram(String, String),

    #[error("Failed to open cgroup '{0}' with error: {1}")]
    OpenCgroup(String, String),

    #[error("CString initialization failed with error: {0}")]
    CString(std::ffi::NulError),

    #[error("Failed to start eBPF/redirector with multiple retries")]
    FailedToStartRedirector,
}

#[derive(Debug, thiserror::Error)]
#[cfg(windows)]
pub enum WindowsApiErrorType {
    #[error("Loading function {0} failed with error: {1}")]
    LoadNetApiFunction(&'static str, libloading::Error),

    #[error("Loading function NetUserGetLocalGroups failed with error: {0}")]
    LoadNetUserGetLocalGroups(libloading::Error),

    #[error("Loading function NetApiBufferFree failed with error: {0}")]
    LoadNetApiBufferFree(libloading::Error),

    #[error("LsaGetLogonSessionData {0}")]
    LsaGetLogonSessionData(String),

    #[error("WinSock::WSAIoctl - {0}")]
    WSAIoctl(String),

    #[error("GlobalMemoryStatusEx failed: {0}")]
    GlobalMemoryStatusEx(std::io::Error),

    #[error("{0}")]
    WindowsOsError(std::io::Error),

    #[error("CryptProtectData failed: {0}")]
    CryptProtectData(std::io::Error),

    #[error("CryptUnprotectData failed: {0}")]
    CryptUnprotectData(std::io::Error),
}

#[cfg(test)]
mod test {
    use super::{BpfErrorType, Error, KeyErrorType};
    use http::StatusCode;

    #[test]
    fn error_formatting_test() {
        let error = Error::Hyper(super::HyperErrorType::ServerError(
            "testurl.com".to_string(),
            StatusCode::from_u16(500).unwrap(),
        ));
        assert_eq!(
            error.to_string(),
            "Failed to get response from testurl.com, status code: 500 Internal Server Error"
        );

        let error = Error::Key(KeyErrorType::SendKeyRequest(
            "acquire".to_string(),
            error.to_string(),
        ));
        assert_eq!(
            error.to_string(),
            "Key error: Failed to send acquire key with error: Failed to get response from testurl.com, status code: 500 Internal Server Error"
        );
    }

    #[test]
    fn bpf_map_errors_include_map_name() {
        for map_name in ["audit_map", "policy_map", "alert_only_map"] {
            let lookup = Error::Bpf(BpfErrorType::MapLookupElem(
                map_name.to_string(),
                "test element".to_string(),
                "Result: -2".to_string(),
            ));
            assert_eq!(
                lookup.to_string(),
                format!(
                    "Failed to lookup element 'test element' in BPF map '{map_name}'. Result: -2"
                )
            );

            let delete = Error::Bpf(BpfErrorType::MapDeleteElem(
                map_name.to_string(),
                "test element".to_string(),
                "Result: -2".to_string(),
            ));
            assert_eq!(
                delete.to_string(),
                format!(
                    "Failed to delete element 'test element' in BPF map '{map_name}'. Result: -2"
                )
            );

            let descriptor = Error::Bpf(BpfErrorType::MapFileDescriptor(
                map_name.to_string(),
                "test error".to_string(),
            ));
            assert_eq!(
                descriptor.to_string(),
                format!("Failed to retrieve file descriptor of the BPF map '{map_name}' with error: test error")
            );
        }
    }
}
