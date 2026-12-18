// Copyright (c) Microsoft Corporation
// SPDX-License-Identifier: MIT
// cspell:ignore APPPOOL PCWSTR lmapibuf securitybaseapi lmaccess WORKGROUPS

use crate::common::{
    error::{Error, WindowsApiErrorType},
    logger,
    result::Result,
};
use libloading::{Library, Symbol};
use once_cell::sync::Lazy;
use std::ffi::c_void;
use std::mem::MaybeUninit;
use std::ptr::null_mut;
use std::{collections::HashMap, ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, // ntdll.dll
    PROCESSINFOCLASS,
};
use windows_sys::Win32::Foundation::{
    ERROR_MORE_DATA, ERROR_NO_SUCH_DOMAIN, LUID, NTSTATUS, PSID, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authentication::Identity;
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_UNICODE_STRING, SECURITY_LOGON_SESSION_DATA,
};
use windows_sys::Win32::Security::{EqualSid, IsValidSid};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetModuleBaseNameW,   // kernel32.dll
    K32GetModuleFileNameExW, // kernel32.dll
};

const LG_INCLUDE_INDIRECT: u32 = 1u32;
const MAX_PREFERRED_LENGTH: u32 = 4294967295u32;
#[repr(C)]
struct LocalgroupUsersInfo0 {
    pub lgrui0_name: windows_sys::core::PWSTR,
}

#[repr(C)]
struct LocalgroupMembersInfo0 {
    pub sid: PSID,
}

struct LsaBuffer(*mut c_void);

impl Drop for LsaBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { Identity::LsaFreeReturnBuffer(self.0) };
        }
    }
}

struct NetApiBuffer(*mut c_void, NetApiBufferFree);

impl Drop for NetApiBuffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // NetApiBufferFree releases a NetAPI allocation; zero means success.
            // Nonzero status is logged. Reference: local Windows SDK lmapibuf.h.
            let status = unsafe { (self.1)(self.0) };
            if status != 0 {
                logger::write_warning(format!("NetApiBufferFree failed ({status})"));
            }
        }
    }
}

static NETAPI32_DLL: Lazy<Library> = Lazy::new(load_netapi32_dll);
fn load_netapi32_dll() -> Library {
    let dll_name = "netapi32.dll\0";
    match unsafe { Library::new(dll_name) } {
        Ok(lib) => lib,
        Err(e) => {
            logger::write_error(format!("Loading {dll_name} failed with error: {e}."));
            panic!("Loading {dll_name} failed with error: {e}");
        }
    }
}

type NetUserGetLocalGroups = unsafe extern "system" fn(
    servername: windows_sys::core::PWSTR,
    username: windows_sys::core::PWSTR,
    level: u32,
    flags: u32,
    bufptr: *mut *mut u8,
    prefmaxlen: u32,
    entriesread: *mut u32,
    totalentries: *mut u32,
) -> u32;

type NetApiBufferFree = unsafe extern "system" fn(buffer: *mut c_void) -> u32;

type NetLocalGroupEnum = unsafe extern "system" fn(
    servername: windows_sys::core::PCWSTR,
    level: u32,
    bufptr: *mut *mut u8,
    prefmaxlen: u32,
    entriesread: *mut u32,
    totalentries: *mut u32,
    resume_handle: *mut usize,
) -> u32;

type NetLocalGroupGetMembers = unsafe extern "system" fn(
    servername: windows_sys::core::PCWSTR,
    groupname: windows_sys::core::PCWSTR,
    level: u32,
    bufptr: *mut *mut u8,
    prefmaxlen: u32,
    entriesread: *mut u32,
    totalentries: *mut u32,
    resume_handle: *mut usize,
) -> u32;

#[allow(clippy::too_many_arguments)]
fn net_user_get_local_groups(
    servername: windows_sys::core::PWSTR,
    username: windows_sys::core::PWSTR,
    level: u32,
    flags: u32,
    bufptr: *mut *mut LocalgroupUsersInfo0,
    prefmaxlen: u32,
    entriesread: *mut u32,
    totalentries: *mut u32,
) -> Result<u32> {
    unsafe {
        let fun_name = "NetUserGetLocalGroups\0";
        let net_user_get_local_groups: Symbol<NetUserGetLocalGroups> = NETAPI32_DLL
            .get(fun_name.as_bytes())
            .map_err(|e| Error::WindowsApi(WindowsApiErrorType::LoadNetUserGetLocalGroups(e)))?;
        let status = net_user_get_local_groups(
            servername,
            username,
            level,
            flags,
            bufptr as *mut *mut u8,
            prefmaxlen,
            entriesread,
            totalentries,
        );
        Ok(status)
    }
}

fn load_net_api_buffer_free() -> Result<NetApiBufferFree> {
    unsafe {
        let fun_name = "NetApiBufferFree\0";
        let net_api_buffer_free: Symbol<NetApiBufferFree> =
            NETAPI32_DLL
                .get(fun_name.as_bytes())
                .map_err(|e| Error::WindowsApi(WindowsApiErrorType::LoadNetApiBufferFree(e)))?;
        Ok(*net_api_buffer_free)
    }
}

/// Determines if the given domain is one of the well-known SID namespaces that require group lookup.
fn uses_sid_group_lookup(domain: &str) -> bool {
    ["NT AUTHORITY", "NT SERVICE", "IIS APPPOOL"]
        .iter()
        .any(|namespace| domain.eq_ignore_ascii_case(namespace))
}

fn should_fallback_to_sid_group_lookup(domain: &str, user_name: &str, status: u32) -> bool {
    status == ERROR_NO_SUCH_DOMAIN
        && domain.eq_ignore_ascii_case("WORKGROUP")
        && user_name.ends_with('$')
}

// The provider must return NetAPI-owned pages of T, with valid pointers in each
// entry until that page is freed. The mapper must return owned values only.
unsafe fn collect_net_api_pages<T, R>(
    operation: &str,
    fetch: impl FnMut(*mut *mut T, *mut u32, *mut usize) -> u32,
    map: impl FnMut(&T) -> Result<Option<R>>,
) -> Result<Vec<R>> {
    let free = load_net_api_buffer_free()?;
    collect_net_api_pages_with_free(operation, free, fetch, map)
}

unsafe fn collect_net_api_pages_with_free<T, R>(
    operation: &str,
    free: NetApiBufferFree,
    mut fetch: impl FnMut(*mut *mut T, *mut u32, *mut usize) -> u32,
    mut map: impl FnMut(&T) -> Result<Option<R>>,
) -> Result<Vec<R>> {
    let mut resume = 0;
    let mut result = Vec::new();
    // NetAPI enumeration with ERROR_MORE_DATA must be continued to completion;
    // leaving it open can retain the underlying RPC enumeration state.
    // https://learn.microsoft.com/windows/win32/api/lmaccess/nf-lmaccess-netlocalgroupgetmembers
    let mut mapping_error = None;
    loop {
        let previous_resume = resume;
        let mut buffer = null_mut();
        let mut count = 0;
        let status = fetch(&mut buffer, &mut count, &mut resume);
        let _buffer = NetApiBuffer(buffer.cast(), free);
        if status != 0 && status != ERROR_MORE_DATA {
            return Err(Error::Io(
                operation.to_string(),
                std::io::Error::from_raw_os_error(status as i32),
            ));
        }
        if count != 0 {
            if buffer.is_null() {
                return Err(Error::Invalid(format!("{operation} returned a null page")));
            }
            if mapping_error.is_none() {
                for entry in std::slice::from_raw_parts(buffer, count as usize) {
                    match map(entry) {
                        Ok(Some(value)) => result.push(value),
                        Ok(None) => {}
                        Err(error) => {
                            mapping_error = Some(error);
                            result.clear();
                            break;
                        }
                    }
                }
            }
        }
        if status == 0 {
            return match mapping_error {
                Some(error) => Err(error),
                None => Ok(result),
            };
        }
        if resume == previous_resume {
            return Err(Error::Invalid(format!(
                "{operation} returned more data without advancing the resume handle"
            )));
        }
    }
}

fn validate_sid(sid: PSID) -> Result<()> {
    // IsValidSid takes a readable SID, returns nonzero if valid, zero otherwise.
    // Null is rejected before the call. Reference: local Windows SDK securitybaseapi.h.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        return Err(Error::Invalid("local group lookup SID".to_string()));
    }
    Ok(())
}

fn local_group_member_matches(member: &LocalgroupMembersInfo0, sid: PSID) -> Result<Option<()>> {
    validate_sid(member.sid)?;
    // EqualSid compares validated SIDs by value: nonzero means equal, zero unequal.
    // Reference: local Windows SDK securitybaseapi.h; no last-error result is used.
    Ok((unsafe { EqualSid(member.sid, sid) } != 0).then_some(()))
}

fn get_local_groups_by_sid(sid: PSID) -> Result<Vec<String>> {
    validate_sid(sid)?;
    unsafe {
        // Library::get resolves NUL-terminated export names; missing symbols
        // propagate as LoadNetApiFunction. The static library outlives each call.
        let enumerate: Symbol<NetLocalGroupEnum> =
            NETAPI32_DLL.get(b"NetLocalGroupEnum\0").map_err(|e| {
                Error::WindowsApi(WindowsApiErrorType::LoadNetApiFunction(
                    "NetLocalGroupEnum",
                    e,
                ))
            })?;
        let members: Symbol<NetLocalGroupGetMembers> = NETAPI32_DLL
            .get(b"NetLocalGroupGetMembers\0")
            .map_err(|e| {
                Error::WindowsApi(WindowsApiErrorType::LoadNetApiFunction(
                    "NetLocalGroupGetMembers",
                    e,
                ))
            })?;
        let groups = collect_net_api_pages(
            "NetLocalGroupEnum",
            |buffer: *mut *mut LocalgroupUsersInfo0, count, resume| {
                let mut total = 0;
                // NetLocalGroupEnum: null server is local, level 0 returns names.
                // Length is bytes; 0 completes, ERROR_MORE_DATA resumes; other
                // statuses propagate. Reference: local Windows SDK lmaccess.h.
                enumerate(
                    std::ptr::null(),
                    0,
                    buffer.cast(),
                    MAX_PREFERRED_LENGTH,
                    count,
                    &mut total,
                    resume,
                )
            },
            |group| {
                if group.lgrui0_name.is_null() {
                    return Err(Error::Invalid("local group name pointer".to_string()));
                }
                Ok(Some(from_pwstr(group.lgrui0_name)))
            },
        )?;
        let mut result = Vec::new();
        for group in groups {
            let name = to_pwstr(&group);
            let matches = collect_net_api_pages(
                "NetLocalGroupGetMembers",
                |buffer: *mut *mut LocalgroupMembersInfo0, count, resume| {
                    let mut total = 0;
                    // NetLocalGroupGetMembers: local server, level 0 returns SIDs.
                    // Name is NUL-terminated UTF-16; byte length and status handling
                    // match NetLocalGroupEnum. Reference: local SDK lmaccess.h.
                    members(
                        std::ptr::null(),
                        name.as_ptr(),
                        0,
                        buffer.cast(),
                        MAX_PREFERRED_LENGTH,
                        count,
                        &mut total,
                        resume,
                    )
                },
                |member| local_group_member_matches(member, sid),
            )?;
            if !matches.is_empty() {
                result.push(group);
            }
        }
        Ok(result)
    }
}

const BUILTIN_SYSTEM_LOGIN_ID_999: u64 = 0x3e7; // SYSTEM user login id
const BUILTIN_SYSTEM_LOGIN_ID_998: u64 = 0x3e6; // SYSTEM user login id
static BUILTIN_USERS: Lazy<HashMap<u64, &str>> = Lazy::new(load_users);
fn load_users() -> HashMap<u64, &'static str> {
    let mut users = HashMap::new();
    users.insert(0x3e4, "NETWORK SERVICE");
    users.insert(0x3e5, "LOCAL SERVICE");
    users.insert(BUILTIN_SYSTEM_LOGIN_ID_998, "SYSTEM");
    users.insert(BUILTIN_SYSTEM_LOGIN_ID_999, "SYSTEM");
    users.insert(0x3e8, "IIS_IUSRS");
    users.insert(0x3e9, "IUSR");
    users
}

/*
    Get user name and user group names
*/
pub fn get_user(logon_id: u64) -> Result<(String, Vec<String>)> {
    // Check if the logon_id is a built-in SYSTEM user
    // if it is, return the user name and an empty group list
    // https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts#default-local-system-accounts
    // It's an internal account that doesn't show up in User Manager, and it can't be added to any groups.
    if logon_id == BUILTIN_SYSTEM_LOGIN_ID_998 || logon_id == BUILTIN_SYSTEM_LOGIN_ID_999 {
        // if logon_id is the SYSTEM user, return it directly
        return Ok((BUILTIN_USERS[&logon_id].to_string(), Vec::new()));
    }

    let mut user_name;
    let luid = LUID {
        LowPart: (logon_id & 0xFFFFFFFF) as u32, // get lower part of 32 bits
        HighPart: (logon_id >> 32) as i32,
    };

    let mut data = MaybeUninit::<*mut SECURITY_LOGON_SESSION_DATA>::uninit();
    let status = unsafe { Identity::LsaGetLogonSessionData(&luid, data.as_mut_ptr()) };
    if status != 0 {
        let e = std::io::Error::from_raw_os_error(status as i32);
        return Err(Error::WindowsApi(
            WindowsApiErrorType::LsaGetLogonSessionData(format!("failed with os error: {e}")),
        ));
    }

    let session_data_ptr = unsafe { data.assume_init() };
    let _session_data_buffer = LsaBuffer(session_data_ptr.cast());
    let session_data = unsafe { &*session_data_ptr };
    if session_data.UserName.Length != 0 {
        user_name = from_unicode_string(&session_data.UserName);
    } else {
        // When calling LsaGetLogonSessionData and receiving a successful return code,
        // but finding that SECURITY_LOGON_SESSION_DATA->UserName.Length is 0,
        // it typically means that the logon session exists but does not have an associated username.
        logger::write_warning(format!(
            "LsaGetLogonSessionData with logon id '{logon_id}' success, but user name is empty."
        ));
        // return OK with UNDEFINED user name and empty groups
        return Ok((super::UNDEFINED.to_string(), Vec::new()));
    }
    let domain = from_unicode_string(&session_data.LogonDomain);
    let user_groups = if uses_sid_group_lookup(&domain) {
        get_local_groups_by_sid(session_data.Sid)?
    } else {
        let domain_user_name = if domain.is_empty() {
            user_name.clone()
        } else {
            format!("{domain}\\{user_name}")
        };
        let (status, groups) = get_local_groups_by_name(&domain_user_name)?;
        if status == 0 {
            groups
        } else if should_fallback_to_sid_group_lookup(&domain, &user_name, status) {
            get_local_groups_by_sid(session_data.Sid)?
        } else {
            let e = std::io::Error::from_raw_os_error(status as i32);
            logger::write_warning(format!(
                "NetUserGetLocalGroups '{domain_user_name}' failed ({status}) with os error: {e}"
            ));
            groups
        }
    };

    // update user name if it's a built-in user
    if BUILTIN_USERS.contains_key(&logon_id) {
        user_name = BUILTIN_USERS[&logon_id].to_string();
    }

    Ok((user_name, user_groups))
}

fn get_local_groups_by_name(domain_user_name: &str) -> Result<(u32, Vec<String>)> {
    let free = load_net_api_buffer_free()?;
    let mut group_count = 0;
    let mut total_group_count = 0;
    let mut group_info = null_mut();
    let status = net_user_get_local_groups(
        null_mut(),
        to_pwstr(domain_user_name).as_mut_ptr(),
        0,
        LG_INCLUDE_INDIRECT,
        &mut group_info,
        MAX_PREFERRED_LENGTH,
        &mut group_count,
        &mut total_group_count,
    )?;
    let _group_info_buffer = NetApiBuffer(group_info.cast(), free);
    let mut user_groups = Vec::new();
    if status == 0 && group_count != 0 {
        let group_info = unsafe {
            std::slice::from_raw_parts(
                group_info as *const u8 as *const LocalgroupUsersInfo0,
                group_count as usize,
            )
        };
        for group in group_info {
            let group_name = from_pwstr(group.lgrui0_name);
            user_groups.push(group_name);
        }
    }

    Ok((status, user_groups))
}

fn from_unicode_string(unicode_string: &LSA_UNICODE_STRING) -> String {
    if unicode_string.Length == 0 {
        return String::new();
    }
    String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(
            unicode_string.Buffer,
            unicode_string.Length as usize / std::mem::size_of::<u16>(),
        )
    })
}

fn from_pwstr(wide_string: *mut u16) -> String {
    let mut len = 0;
    while unsafe { *wide_string.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(wide_string, len) })
}

fn to_pwstr(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

/*
    Get process information
*/
const MAX_PATH: usize = 260;
const STATUS_BUFFER_OVERFLOW: NTSTATUS = -2147483643;
const STATUS_BUFFER_TOO_SMALL: NTSTATUS = -1073741789;
const STATUS_INFO_LENGTH_MISMATCH: NTSTATUS = -1073741820;
const PROCESS_COMMAND_LINE_INFORMATION_CLASS: PROCESSINFOCLASS = 60;

pub fn get_process_cmd(handler: isize) -> Result<String> {
    let mut return_length = 0;
    let status: NTSTATUS = unsafe {
        NtQueryInformationProcess(
            handler,
            PROCESS_COMMAND_LINE_INFORMATION_CLASS,
            null_mut(),
            0,
            &mut return_length as *mut _,
        )
    };

    if status != STATUS_BUFFER_OVERFLOW
        && status != STATUS_BUFFER_TOO_SMALL
        && status != STATUS_INFO_LENGTH_MISMATCH
    {
        return Err(Error::WindowsApi(WindowsApiErrorType::WindowsOsError(
            std::io::Error::from_raw_os_error(status),
        )));
    }
    #[cfg(test)]
    println!("return_length: {return_length}");

    let buf_len = (return_length as usize) / 2;
    let mut buffer: Vec<u16> = vec![0; buf_len + 1];
    buffer.resize(buf_len + 1, 0); // set everything to 0

    let status: NTSTATUS = unsafe {
        NtQueryInformationProcess(
            handler,
            PROCESS_COMMAND_LINE_INFORMATION_CLASS,
            buffer.as_mut_ptr() as *mut _,
            return_length,
            &mut return_length as *mut _,
        )
    };
    if status < 0 {
        #[cfg(test)]
        eprintln!("NtQueryInformationProcess failed with status: {status}");
        return Err(Error::WindowsApi(WindowsApiErrorType::WindowsOsError(
            std::io::Error::from_raw_os_error(status),
        )));
    }
    unsafe { buffer.set_len(buf_len) };
    buffer.push(0);

    let cmd_buffer = unsafe { *(buffer.as_ptr() as *const UNICODE_STRING) };

    let cmd = String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(cmd_buffer.Buffer, (cmd_buffer.Length / 2) as usize)
    });

    // Only keep the first few arguments to avoid capturing credentials
    // that may appear in later command-line arguments
    Ok(truncate_cmd_args(&cmd, super::MAX_CMD_ARGS))
}

/// Truncate a command line string to at most `max_args` arguments,
/// respecting double-quoted strings that may contain whitespace.
fn truncate_cmd_args(cmd: &str, max_args: usize) -> String {
    let mut args = Vec::new();
    let mut chars = cmd.chars().peekable();

    while args.len() < max_args {
        // Skip whitespace between arguments
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }

        let mut arg = String::new();
        if chars.peek() == Some(&'"') {
            // Quoted argument — consume until closing quote
            arg.push(chars.next().unwrap()); // opening "
            for c in chars.by_ref() {
                arg.push(c);
                if c == '"' {
                    break;
                }
            }
        } else {
            // Unquoted argument — consume until whitespace
            while chars.peek().is_some_and(|c| !c.is_whitespace()) {
                arg.push(chars.next().unwrap());
            }
        }
        args.push(arg);
    }

    args.join(" ")
}

#[allow(dead_code)]
pub fn get_process_name(handler: isize) -> Result<PathBuf> {
    unsafe {
        let mut buffer = [0u16; MAX_PATH + 1];
        let size = K32GetModuleBaseNameW(handler, 0, buffer.as_mut_ptr(), buffer.len() as u32);
        if size == 0 {
            return Err(Error::WindowsApi(WindowsApiErrorType::WindowsOsError(
                std::io::Error::last_os_error(),
            )));
        }
        Ok(PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
    }
}

pub fn get_process_full_name(handler: isize) -> Result<PathBuf> {
    unsafe {
        let mut buffer = [0u16; MAX_PATH + 1];
        let size = K32GetModuleFileNameExW(handler, 0, buffer.as_mut_ptr(), buffer.len() as u32);
        if size == 0 {
            return Err(Error::WindowsApi(WindowsApiErrorType::WindowsOsError(
                std::io::Error::last_os_error(),
            )));
        }
        Ok(PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::mem::MaybeUninit;
    use windows_sys::Win32::Foundation::LUID;
    use windows_sys::Win32::Security::Authentication::Identity;
    use windows_sys::Win32::Security::{SID, SID_IDENTIFIER_AUTHORITY};

    #[derive(Default)]
    struct NetApiPageTracker {
        active: bool,
        next_generation: usize,
        outstanding: HashMap<usize, usize>,
        releases: HashMap<usize, u32>,
        release_statuses: HashMap<usize, u32>,
        violations: Vec<String>,
    }

    thread_local! {
        static NET_API_PAGE_TRACKER: RefCell<NetApiPageTracker> =
            RefCell::new(NetApiPageTracker::default());
    }

    struct NetApiPageTrackerFixture;

    impl NetApiPageTrackerFixture {
        fn start() -> Self {
            NET_API_PAGE_TRACKER.with(|tracker| {
                *tracker.borrow_mut() = NetApiPageTracker::default();
                tracker.borrow_mut().active = true;
            });
            Self
        }

        fn assert_released_exactly_once(&self, expected_allocations: usize) {
            NET_API_PAGE_TRACKER.with(|tracker| {
                let tracker = tracker.borrow();
                assert!(tracker.active);
                assert!(
                    tracker.outstanding.is_empty(),
                    "outstanding NetAPI pages: {:?}",
                    tracker.outstanding
                );
                assert!(
                    tracker.violations.is_empty(),
                    "NetAPI release violations: {:?}",
                    tracker.violations
                );
                assert_eq!(tracker.releases.len(), expected_allocations);
                assert!(
                    tracker.releases.values().all(|count| *count == 1),
                    "release counts: {:?}",
                    tracker.releases
                );
                assert_eq!(tracker.release_statuses.len(), expected_allocations);
                assert!(
                    tracker.release_statuses.values().all(|status| *status == 0),
                    "NetApiBufferFree statuses: {:?}",
                    tracker.release_statuses
                );
                assert_eq!(tracker.next_generation, expected_allocations);
            });
        }
    }

    impl Drop for NetApiPageTrackerFixture {
        fn drop(&mut self) {
            let outstanding = NET_API_PAGE_TRACKER.with(|tracker| {
                tracker
                    .borrow_mut()
                    .outstanding
                    .drain()
                    .map(|(pointer, _)| pointer)
                    .collect::<Vec<_>>()
            });
            let free = load_net_api_buffer_free();
            if let Ok(free) = free {
                for pointer in outstanding {
                    unsafe {
                        free(pointer as *mut c_void);
                    }
                }
            }
            NET_API_PAGE_TRACKER.with(|tracker| {
                *tracker.borrow_mut() = NetApiPageTracker::default();
            });
        }
    }

    unsafe extern "system" fn counting_net_api_buffer_free(buffer: *mut c_void) -> u32 {
        let pointer = buffer as usize;
        let generation = NET_API_PAGE_TRACKER.with(|tracker| {
            let mut tracker = tracker.borrow_mut();
            if let Some(generation) = tracker.outstanding.remove(&pointer) {
                *tracker.releases.entry(generation).or_default() += 1;
                Some(generation)
            } else {
                tracker
                    .violations
                    .push(format!("unexpected release for NetAPI page {pointer:#x}"));
                None
            }
        });
        if generation.is_none() {
            return 1;
        }
        let free = load_net_api_buffer_free();
        let status = match free {
            Ok(free) => free(buffer),
            Err(_) => 1,
        };
        NET_API_PAGE_TRACKER.with(|tracker| {
            if let Some(generation) = generation {
                tracker
                    .borrow_mut()
                    .release_statuses
                    .insert(generation, status);
            }
        });
        status
    }

    fn sid_groups_test_sid(rid: u32) -> SID {
        SID {
            Revision: 1,
            SubAuthorityCount: 1,
            IdentifierAuthority: SID_IDENTIFIER_AUTHORITY {
                Value: [0, 0, 0, 0, 0, 5],
            },
            SubAuthority: [rid],
        }
    }

    unsafe fn sid_groups_test_page<T: Copy>(values: &[T]) -> *mut T {
        type Allocate = unsafe extern "system" fn(u32, *mut *mut c_void) -> u32;
        // Library::get requires the exact NUL-terminated export; test setup
        // fails on missing symbols rather than substituting another allocator.
        let allocate: Symbol<Allocate> = NETAPI32_DLL.get(b"NetApiBufferAllocate\0").unwrap();
        let mut buffer = null_mut();
        // NetApiBufferAllocate takes bytes and returns zero plus a buffer on
        // success. Allocation errors fail the test; pages use NetApiBufferFree.
        // Reference: local Windows SDK lmapibuf.h.
        assert_eq!(
            allocate(std::mem::size_of_val(values) as u32, &mut buffer),
            0
        );
        NET_API_PAGE_TRACKER.with(|tracker| {
            let mut tracker = tracker.borrow_mut();
            if !tracker.active {
                return;
            }
            let generation = tracker.next_generation;
            assert!(
                tracker
                    .outstanding
                    .insert(buffer as usize, generation)
                    .is_none(),
                "allocator reused an outstanding NetAPI page"
            );
            tracker.next_generation += 1;
        });
        std::ptr::copy_nonoverlapping(values.as_ptr(), buffer.cast(), values.len());
        buffer.cast()
    }

    #[test]
    fn sid_groups_namespace_routing() {
        for domain in [
            "NT AUTHORITY",
            "nt authority",
            "NT Service",
            "IIS APPPOOL",
            "iis apppool",
        ] {
            assert!(uses_sid_group_lookup(domain), "{domain}");
        }
        for domain in [
            "",
            "EXAMPLE",
            "COMPUTER",
            "NT SERVICE OTHER",
            "NT SERVICE ",
            " NT SERVICE",
            "IIS APPPOOL\\DefaultAppPool",
            "NT SERVICE\u{100}",
        ] {
            assert!(!uses_sid_group_lookup(domain), "{domain}");
        }
    }

    #[test]
    fn sid_groups_workgroup_machine_account_fallback_routing() {
        for (domain, user) in [
            ("WORKGROUP", "gb0000004$"),
            ("workgroup", "gb0000000$"),
            ("WorkGroup", "machine$"),
        ] {
            assert!(should_fallback_to_sid_group_lookup(
                domain,
                user,
                ERROR_NO_SUCH_DOMAIN
            ));
        }
        for (domain, user, status) in [
            ("WORKGROUPS", "gb0000004$", ERROR_NO_SUCH_DOMAIN),
            (" WORKGROUP", "gb0000004$", ERROR_NO_SUCH_DOMAIN),
            ("WORKGROUP ", "gb0000004$", ERROR_NO_SUCH_DOMAIN),
            ("WORKGROUP", "", ERROR_NO_SUCH_DOMAIN),
            ("WORKGROUP", "gb0000004", ERROR_NO_SUCH_DOMAIN),
            ("WORKGROUP", "$gb0000004", ERROR_NO_SUCH_DOMAIN),
            ("WORKGROUP", "gb$0000004", ERROR_NO_SUCH_DOMAIN),
            ("EXAMPLE", "gb0000004$", ERROR_NO_SUCH_DOMAIN),
            ("WORKGROUP", "gb0000004$", 0),
            ("WORKGROUP", "gb0000004$", 5),
            ("WORKGROUP", "gb0000004$", ERROR_MORE_DATA),
        ] {
            assert!(!should_fallback_to_sid_group_lookup(domain, user, status));
        }
    }

    #[test]
    fn sid_groups_utf16_names_and_counted_domain() {
        let expected = "NT SERVICE\u{100}\u{1f600}";
        let mut wide: Vec<u16> = expected.encode_utf16().collect();
        let counted = LSA_UNICODE_STRING {
            Length: (wide.len() * 2) as u16,
            MaximumLength: (wide.len() * 2) as u16,
            Buffer: wide.as_mut_ptr(),
        };
        assert_eq!(from_unicode_string(&counted), expected);
        assert!(!uses_sid_group_lookup(&from_unicode_string(&counted)));
        assert!(from_unicode_string(&LSA_UNICODE_STRING {
            Length: 0,
            MaximumLength: 0,
            Buffer: null_mut(),
        })
        .is_empty());
        wide.push(0);
        assert_eq!(from_pwstr(wide.as_mut_ptr()), expected);
    }

    #[test]
    fn sid_groups_compare_sid_values_and_reject_invalid_sids() {
        let mut target = sid_groups_test_sid(19);
        let mut equal = sid_groups_test_sid(19);
        let mut different = sid_groups_test_sid(20);
        let sid = (&mut target as *mut SID).cast();
        let member = LocalgroupMembersInfo0 {
            sid: (&mut equal as *mut SID).cast(),
        };
        assert_ne!(member.sid, sid);
        assert_eq!(local_group_member_matches(&member, sid).unwrap(), Some(()));
        assert_eq!(
            local_group_member_matches(
                &LocalgroupMembersInfo0 {
                    sid: (&mut different as *mut SID).cast(),
                },
                sid
            )
            .unwrap(),
            None
        );
        assert!(
            local_group_member_matches(&LocalgroupMembersInfo0 { sid: null_mut() }, sid).is_err()
        );
        assert!(get_local_groups_by_sid(null_mut()).is_err());
        target.Revision = 0;
        assert!(get_local_groups_by_sid((&mut target as *mut SID).cast()).is_err());
    }

    #[test]
    fn sid_groups_pagination_owns_names_and_preserves_resume_width() {
        let deallocation = NetApiPageTrackerFixture::start();
        let mut first = to_pwstr("First\u{7528}\u{6237}");
        let mut second = to_pwstr("Second");
        let mut calls = 0;
        let groups = unsafe {
            collect_net_api_pages_with_free(
                "test enumeration",
                counting_net_api_buffer_free,
                |buffer: *mut *mut *mut u16, count, resume| {
                    let name = match calls {
                        0 => {
                            assert_eq!(*resume, 0);
                            *resume = usize::MAX - 1;
                            first.as_mut_ptr()
                        }
                        1 => {
                            assert_eq!(*resume, usize::MAX - 1);
                            second.as_mut_ptr()
                        }
                        _ => panic!("unexpected page"),
                    };
                    *buffer = sid_groups_test_page(&[name]);
                    *count = 1;
                    calls += 1;
                    if calls == 1 {
                        ERROR_MORE_DATA
                    } else {
                        0
                    }
                },
                |name| Ok(Some(from_pwstr(*name))),
            )
            .unwrap()
        };
        first.fill(0);
        second.fill(0);
        assert_eq!(calls, 2);
        assert_eq!(groups, ["First\u{7528}\u{6237}", "Second"]);
        deallocation.assert_released_exactly_once(2);
    }

    #[test]
    fn sid_groups_pagination_discards_results_on_later_error() {
        let deallocation = NetApiPageTrackerFixture::start();
        let mut calls = 0;
        let result: Result<Vec<()>> = unsafe {
            collect_net_api_pages_with_free(
                "test members",
                counting_net_api_buffer_free,
                |buffer: *mut *mut u32, count, resume| {
                    *buffer = sid_groups_test_page(&[19]);
                    *count = 1;
                    calls += 1;
                    if calls == 1 {
                        *resume = 1;
                        ERROR_MORE_DATA
                    } else {
                        5 // ERROR_ACCESS_DENIED, even after a matching first page
                    }
                },
                |rid| Ok((*rid == 19).then_some(())),
            )
        };
        assert_eq!(calls, 2);
        deallocation.assert_released_exactly_once(2);
        match result {
            Err(Error::Io(operation, error)) => {
                assert_eq!(operation, "test members");
                assert_eq!(error.raw_os_error(), Some(5));
            }
            other => panic!("expected enumeration error, got {other:?}"),
        }
    }

    #[test]
    fn sid_groups_pagination_drains_after_mapping_error() {
        let deallocation = NetApiPageTrackerFixture::start();
        let mut calls = 0;
        let mut map_calls = 0;
        let result: Result<Vec<()>> = unsafe {
            collect_net_api_pages_with_free(
                "test members",
                counting_net_api_buffer_free,
                |buffer: *mut *mut u32, count, resume| {
                    calls += 1;
                    match calls {
                        1 => {
                            *buffer = sid_groups_test_page(&[1, 2]);
                            *count = 2;
                            *resume = 11;
                            ERROR_MORE_DATA
                        }
                        2 => {
                            *buffer = sid_groups_test_page(&[3]);
                            *count = 1;
                            assert_eq!(*resume, 11);
                            *resume = 27;
                            ERROR_MORE_DATA
                        }
                        3 => {
                            *buffer = sid_groups_test_page(&[4]);
                            *count = 1;
                            assert_eq!(*resume, 27);
                            0
                        }
                        _ => panic!("enumeration was not drained exactly once"),
                    }
                },
                |value: &u32| {
                    map_calls += 1;
                    if *value == 1 {
                        Ok(Some(()))
                    } else {
                        Err(Error::Invalid(
                            "injected SID validation failure".to_string(),
                        ))
                    }
                },
            )
        };
        assert_eq!(calls, 3);
        assert_eq!(map_calls, 2);
        deallocation.assert_released_exactly_once(3);
        match result {
            Err(Error::Invalid(message)) => {
                assert_eq!(message, "injected SID validation failure");
            }
            other => panic!("expected mapping error, got {other:?}"),
        }
    }

    #[test]
    fn sid_groups_pagination_native_error_overrides_mapping_error() {
        let deallocation = NetApiPageTrackerFixture::start();
        let mut calls = 0;
        let mut map_calls = 0;
        let result: Result<Vec<()>> = unsafe {
            collect_net_api_pages_with_free(
                "test members",
                counting_net_api_buffer_free,
                |buffer: *mut *mut u32, count, resume| {
                    calls += 1;
                    if calls == 1 {
                        *buffer = sid_groups_test_page(&[1]);
                        *count = 1;
                        *resume = 1;
                        ERROR_MORE_DATA
                    } else {
                        *buffer = sid_groups_test_page(&[2]);
                        *count = 1;
                        5
                    }
                },
                |_: &u32| {
                    map_calls += 1;
                    Err(Error::Invalid(
                        "injected SID validation failure".to_string(),
                    ))
                },
            )
        };
        assert_eq!(calls, 2);
        assert_eq!(map_calls, 1);
        deallocation.assert_released_exactly_once(2);
        match result {
            Err(Error::Io(operation, error)) => {
                assert_eq!(operation, "test members");
                assert_eq!(error.raw_os_error(), Some(5));
            }
            other => panic!("expected native continuation error, got {other:?}"),
        }
    }

    #[test]
    fn sid_groups_pagination_terminal_mapping_error_frees_page() {
        let deallocation = NetApiPageTrackerFixture::start();
        let result: Result<Vec<()>> = unsafe {
            collect_net_api_pages_with_free(
                "test members",
                counting_net_api_buffer_free,
                |buffer: *mut *mut u32, count, _| {
                    *buffer = sid_groups_test_page(&[1]);
                    *count = 1;
                    0
                },
                |_| {
                    Err(Error::Invalid(
                        "injected terminal mapping failure".to_string(),
                    ))
                },
            )
        };
        deallocation.assert_released_exactly_once(1);
        match result {
            Err(Error::Invalid(message)) => {
                assert_eq!(message, "injected terminal mapping failure");
            }
            other => panic!("expected terminal mapping error, got {other:?}"),
        }
    }

    #[test]
    fn sid_groups_pagination_empty_invalid_and_mapping_error() {
        unsafe {
            let empty =
                collect_net_api_pages::<u32, u32>("empty", |_, _, _| 0, |value| Ok(Some(*value)))
                    .unwrap();
            assert!(empty.is_empty());
            assert!(collect_net_api_pages::<u32, u32>(
                "null page",
                |_, count, _| {
                    *count = 1;
                    0
                },
                |value| Ok(Some(*value)),
            )
            .is_err());
            assert!(collect_net_api_pages::<u32, u32>(
                "no progress",
                |_, _, _| ERROR_MORE_DATA,
                |value| Ok(Some(*value)),
            )
            .is_err());
            assert!(collect_net_api_pages::<u32, u32>(
                "mapping error",
                |buffer, count, _| {
                    *buffer = sid_groups_test_page(&[1]);
                    *count = 1;
                    0
                },
                |_| Err(Error::Invalid("injected mapping failure".to_string())),
            )
            .is_err());
        }
    }

    #[test]
    fn sid_groups_local_enumeration_read_only() {
        unsafe {
            // Resolve exact exports; missing symbols fail setup. Reference:
            // cached libloading bindings and local Windows SDK lmaccess.h.
            let enumerate: Symbol<NetLocalGroupEnum> =
                NETAPI32_DLL.get(b"NetLocalGroupEnum\0").unwrap();
            let members: Symbol<NetLocalGroupGetMembers> =
                NETAPI32_DLL.get(b"NetLocalGroupGetMembers\0").unwrap();
            let groups = collect_net_api_pages(
                "test local groups",
                |buffer: *mut *mut LocalgroupUsersInfo0, count, resume| {
                    let mut total = 0;
                    // Same local level-0 enumeration contract as production:
                    // byte length, zero completion, ERROR_MORE_DATA pagination.
                    enumerate(
                        std::ptr::null(),
                        0,
                        buffer.cast(),
                        MAX_PREFERRED_LENGTH,
                        count,
                        &mut total,
                        resume,
                    )
                },
                |group| Ok(Some(from_pwstr(group.lgrui0_name))),
            )
            .unwrap();
            let mut verified = false;
            for group in groups {
                let name = to_pwstr(&group);
                collect_net_api_pages(
                    "test local group members",
                    |buffer: *mut *mut LocalgroupMembersInfo0, count, resume| {
                        let mut total = 0;
                        // Local level-0 SIDs, name in UTF-16, byte length;
                        // non-success statuses fail the test via the collector.
                        members(
                            std::ptr::null(),
                            name.as_ptr(),
                            0,
                            buffer.cast(),
                            MAX_PREFERRED_LENGTH,
                            count,
                            &mut total,
                            resume,
                        )
                    },
                    |member| {
                        if !verified {
                            let actual = get_local_groups_by_sid(member.sid)?;
                            assert!(actual.contains(&group));
                            verified = true;
                        }
                        Ok(None::<()>)
                    },
                )
                .unwrap();
                if verified {
                    break;
                }
            }
            assert!(
                verified,
                "test requires an existing direct local-group member"
            );
        }
    }

    #[tokio::test]
    async fn get_user_test() {
        unsafe {
            let mut data = MaybeUninit::<*mut LUID>::uninit();
            let mut count: u32 = 10;
            let status = Identity::LsaEnumerateLogonSessions(&mut count, data.as_mut_ptr());
            println!(
                "Identity::LsaEnumerateLogonSessions return value: {}",
                status
            );
            for i in 0..count {
                let uid: LUID = *data.assume_init().offset(i as isize);
                println!("LUID: {:?} - {:?}", uid.HighPart, uid.LowPart);
                let logon_id: u64 = (uid.HighPart as u64) << 32 | uid.LowPart as u64;
                println!("LogonId: {}", logon_id);
                let user = super::get_user(logon_id).unwrap();
                let user_name = user.0;
                let user_groups = user.1;
                println!("UserName: {}", user_name);
                println!("UserGroups: {}", user_groups.join(", "));
                assert_ne!(String::new(), user_name, "user_name cannot be empty.");
            }
            // Couldn't find any user with group in our internal test environment
            // assert!(
            //     false,
            //     "test failed after enumerated all logon session accounts."
            // );
        }
    }

    #[test]
    fn get_process_test() {
        use windows_sys::Win32::System::Threading::{PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

        let pid = std::process::id();
        let options = PROCESS_QUERY_INFORMATION | PROCESS_VM_READ;
        let handler = proxy_agent_shared::windows::get_process_handler(pid, options).unwrap();
        let name = super::get_process_name(handler).unwrap();
        let full_name = super::get_process_full_name(handler).unwrap();
        let cmd = super::get_process_cmd(handler).unwrap();

        assert!(
            !name.as_os_str().is_empty(),
            "process name should not be empty"
        );
        assert!(
            !full_name.as_os_str().is_empty(),
            "process full name should not be empty"
        );
        assert!(!cmd.is_empty(), "process cmd should not be empty");
    }

    #[test]
    fn truncate_cmd_args_tests() {
        // no arguments
        let result = super::truncate_cmd_args("", 4);
        assert_eq!(result, "", "empty input should return empty string");

        // fewer than max args
        let result = super::truncate_cmd_args("app.exe arg1", 4);
        assert_eq!(
            result, "app.exe arg1",
            "should return all args when fewer than max"
        );

        // exactly max args
        let result = super::truncate_cmd_args("app.exe arg1 arg2 arg3 --secret=password", 4);
        assert_eq!(
            result, "app.exe arg1 arg2 arg3",
            "should truncate to first 4 args"
        );

        // more than max args and quoted arg with spaces
        let result = super::truncate_cmd_args(
            r#""C:\Program Files\app.exe" arg1 "arg with spaces" arg3 --secret=password"#,
            4,
        );
        assert_eq!(
            result, r#""C:\Program Files\app.exe" arg1 "arg with spaces" arg3"#,
            "should treat quoted strings with whitespace as single args"
        );
    }
}
