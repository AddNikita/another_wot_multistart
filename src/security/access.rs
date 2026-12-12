//! Access masks and classification of refusals.
//!
//! The numeric codes are spelled out instead of imported from the `windows` crate so that the
//! classification is testable on the Linux host, and so both code spaces (`Win32` errors and
//! `NTSTATUS` values) are visible in one place. This module holds no domain results: it maps
//! raw codes onto the enums from [`crate::object::types`] and nothing else.

use crate::object::types::{HandleAccess, ProcessAccess};

/// `PROCESS_DUP_HANDLE`: the only right requested on a target process.
///
/// It is exactly what `DuplicateHandle` needs, and nothing more: `PROCESS_VM_READ` and
/// `PROCESS_QUERY_INFORMATION` are never requested (ADR 0003, ADR 0004).
pub const PROCESS_DUP_HANDLE: u32 = 0x0040;

/// `ERROR_ACCESS_DENIED`.
pub const ERROR_ACCESS_DENIED: u32 = 5;
/// `ERROR_INVALID_HANDLE`.
pub const ERROR_INVALID_HANDLE: u32 = 6;
/// `ERROR_GEN_FAILURE`; an infrastructure failure with no more specific code.
pub const ERROR_GEN_FAILURE: u32 = 31;
/// `ERROR_NOT_SUPPORTED`.
pub const ERROR_NOT_SUPPORTED: u32 = 50;
/// `ERROR_INVALID_PARAMETER`; `OpenProcess` reports it for a PID that is not running.
pub const ERROR_INVALID_PARAMETER: u32 = 87;
/// `ERROR_NOT_FOUND`.
pub const ERROR_NOT_FOUND: u32 = 1168;
/// `ERROR_TIMEOUT`; used for a pass the watchdog abandoned.
pub const ERROR_TIMEOUT: u32 = 1460;

/// `STATUS_ACCESS_DENIED`.
pub const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
/// `STATUS_INVALID_HANDLE`.
pub const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
/// `STATUS_NOT_IMPLEMENTED`; the answer for host builds without Win32.
pub const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
/// `STATUS_UNSUCCESSFUL`; used when a pass could not even be started.
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
/// `STATUS_INFO_LENGTH_MISMATCH`; the buffer was too small.
pub const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
/// `STATUS_BUFFER_TOO_SMALL`.
pub const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023u32 as i32;
/// `STATUS_BUFFER_OVERFLOW`; a success-severity warning meaning "data truncated".
pub const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005u32 as i32;
/// `STATUS_NO_MEMORY`.
pub const STATUS_NO_MEMORY: i32 = 0xC000_0017u32 as i32;
/// `STATUS_TIMEOUT`; the pass did not finish within its budget.
pub const STATUS_TIMEOUT: i32 = 0x0000_0102;

/// Reports whether a Win32 code means "that process does not exist".
///
/// A game restarting while the pass runs is an ordinary race, not a fault, so the scanner
/// reports it as [`ProcessAccess::Exited`] rather than as a refusal.
pub fn is_process_gone_win32(code: u32) -> bool {
    code == ERROR_INVALID_PARAMETER || code == ERROR_NOT_FOUND
}

/// Classifies a failed `OpenProcess`.
pub fn classify_open_process(code: u32) -> ProcessAccess {
    if is_process_gone_win32(code) {
        ProcessAccess::Exited
    } else {
        ProcessAccess::Denied(code)
    }
}

/// Classifies a failed `DuplicateHandle`/`CloseHandle`.
///
/// `ERROR_INVALID_HANDLE` means the entry went stale between the snapshot and the call; the
/// process handle is valid, so it is not reported as "process exited".
pub fn classify_handle_win32(code: u32) -> HandleAccess {
    match code {
        ERROR_ACCESS_DENIED => HandleAccess::Denied(ERROR_ACCESS_DENIED),
        ERROR_INVALID_HANDLE => HandleAccess::InvalidHandle,
        other => HandleAccess::Failed(other as i32),
    }
}

/// Classifies a failed `NtQueryObject`.
pub fn classify_status(status: i32) -> HandleAccess {
    match status {
        STATUS_ACCESS_DENIED => HandleAccess::Denied(ERROR_ACCESS_DENIED),
        STATUS_INVALID_HANDLE => HandleAccess::InvalidHandle,
        other => HandleAccess::Failed(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vanished_process_is_reported_as_exited() {
        assert_eq!(
            classify_open_process(ERROR_INVALID_PARAMETER),
            ProcessAccess::Exited
        );
        assert_eq!(
            classify_open_process(ERROR_NOT_FOUND),
            ProcessAccess::Exited
        );
    }

    #[test]
    fn denied_process_keeps_its_code() {
        assert_eq!(
            classify_open_process(ERROR_ACCESS_DENIED),
            ProcessAccess::Denied(ERROR_ACCESS_DENIED)
        );
    }

    #[test]
    fn handle_refusals_are_split_from_stale_handles() {
        assert_eq!(
            classify_handle_win32(ERROR_ACCESS_DENIED),
            HandleAccess::Denied(ERROR_ACCESS_DENIED)
        );
        assert_eq!(
            classify_handle_win32(ERROR_INVALID_HANDLE),
            HandleAccess::InvalidHandle
        );
        assert_eq!(classify_handle_win32(87), HandleAccess::Failed(87));
    }

    #[test]
    fn ntstatus_denial_is_translated_to_the_win32_code() {
        assert_eq!(
            classify_status(STATUS_ACCESS_DENIED),
            HandleAccess::Denied(ERROR_ACCESS_DENIED)
        );
        assert_eq!(
            classify_status(STATUS_INVALID_HANDLE),
            HandleAccess::InvalidHandle
        );
        assert_eq!(
            classify_status(STATUS_NOT_IMPLEMENTED),
            HandleAccess::Failed(STATUS_NOT_IMPLEMENTED)
        );
    }

    #[test]
    fn only_process_dup_handle_is_requested() {
        assert_eq!(PROCESS_DUP_HANDLE, 0x0040);
    }
}
