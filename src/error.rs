//! Infrastructure errors produced while watching the process list.
//!
//! These are *not* domain results: access decisions for individual objects live in
//! `object::types` and are modelled as data, not as errors.
//!
//! Error text is deliberately ASCII and independent of the machine's locale. The `windows`
//! crate's `Error::message()` calls `FormatMessage`, which returns the operating system's
//! display language; on a Russian Windows that injected Cyrillic into the log, where the
//! console code page then mangled it. A raw code plus a fixed English name is stable,
//! greppable, and safe to write to any console.

use std::fmt;
use std::io;

/// Failure of an infrastructure step (enumerating processes, opening one of them).
#[derive(Debug)]
pub enum MonitorError {
    /// The process list itself could not be obtained, so the poll tick has no data at all.
    Snapshot {
        operation: &'static str,
        /// Raw Win32/HRESULT code as reported by the `windows` crate.
        code: i32,
    },
    /// A single process could not be inspected.
    Process {
        pid: u32,
        operation: &'static str,
        code: i32,
    },
    /// Anything that is not a Win32 call failure (thread spawn, file I/O in tests).
    Io(io::Error),
}

impl MonitorError {
    /// Builds a [`MonitorError::Snapshot`] from a Win32 error code.
    pub fn snapshot(operation: &'static str, code: i32) -> Self {
        Self::Snapshot { operation, code }
    }

    /// Builds a [`MonitorError::Process`] from a Win32 error code.
    pub fn process(pid: u32, operation: &'static str, code: i32) -> Self {
        Self::Process {
            pid,
            operation,
            code,
        }
    }

    /// Reports whether the failure means "this process does not exist (any more)".
    ///
    /// `OpenProcess` reports `ERROR_INVALID_PARAMETER` for a PID that is not running, and
    /// `GetProcessTimes` can report `ERROR_INVALID_PARAMETER` or `ERROR_NOT_FOUND` for a
    /// handle whose process exited a moment ago. A missing process is an ordinary race, not
    /// a fault worth a warning, so callers use this to tell the two apart.
    pub fn is_process_gone(&self) -> bool {
        matches!(
            self,
            Self::Process { code, .. } if *code == ERROR_INVALID_PARAMETER || *code == ERROR_NOT_FOUND
        )
    }
}

// Spelled out numerically because the `windows` crate is Windows-only and these codes are
// needed in host builds and their tests as well.
const ERROR_INVALID_PARAMETER: i32 = 87;
const ERROR_NOT_FOUND: i32 = 1168;

/// Fixed English name for a Win32 error code.
///
/// This replaces `FormatMessage`, whose output follows the OS display language. Codes outside
/// the list keep their number in the log, which is what a diagnostic report needs anyway.
pub fn describe_win32(code: i32) -> &'static str {
    match code {
        2 => "file not found",
        5 => "access denied",
        6 => "invalid handle",
        8 => "not enough memory",
        14 => "out of memory",
        18 => "no more files",
        24 => "bad length",
        87 => "invalid parameter",
        1168 => "element not found",
        1450 => "insufficient system resources",
        299 => "partial copy",
        _ => "win32 error",
    }
}

impl fmt::Display for MonitorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot { operation, code } => write!(
                f,
                "{operation} failed: 0x{code:08X} ({})",
                describe_win32(*code)
            ),
            Self::Process {
                pid,
                operation,
                code,
            } => write!(
                f,
                "{operation} failed for pid {pid}: 0x{code:08X} ({})",
                describe_win32(*code)
            ),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for MonitorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Snapshot { .. } | Self::Process { .. } => None,
        }
    }
}

impl From<io::Error> for MonitorError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vanished_process_is_not_a_fault() {
        assert!(MonitorError::process(10, "OpenProcess", 87).is_process_gone());
        assert!(MonitorError::process(10, "GetProcessTimes", 1168).is_process_gone());
    }

    #[test]
    fn access_denied_is_a_fault() {
        let denied = MonitorError::process(10, "OpenProcess", 5);
        assert!(!denied.is_process_gone());
    }

    #[test]
    fn snapshot_and_io_errors_are_never_process_gone() {
        assert!(!MonitorError::snapshot("CreateToolhelp32Snapshot", 87).is_process_gone());
        assert!(!MonitorError::from(io::Error::other("boom")).is_process_gone());
    }

    #[test]
    fn display_carries_operation_pid_and_raw_code() {
        let err = MonitorError::process(4242, "OpenProcess", 5);
        let text = err.to_string();
        assert!(text.contains("OpenProcess"), "{text}");
        assert!(text.contains("4242"), "{text}");
        assert!(text.contains("0x00000005"), "{text}");
    }

    #[test]
    fn display_text_is_ascii_only() {
        // `FormatMessage` returned Cyrillic on a Russian Windows, which the console code page
        // then mangled. Nothing this module renders may depend on the OS language.
        for code in [0, 2, 5, 6, 87, 299, 1168, 1450, -1] {
            let text = MonitorError::process(1, "OpenProcess", code).to_string();
            assert!(text.is_ascii(), "non-ASCII for code {code}: {text}");
        }
        for code in [0, 5, 87, -1] {
            let text = MonitorError::snapshot("CreateToolhelp32Snapshot", code).to_string();
            assert!(text.is_ascii(), "non-ASCII for code {code}: {text}");
        }
    }

    #[test]
    fn known_codes_get_a_stable_english_name() {
        assert_eq!(describe_win32(5), "access denied");
        assert_eq!(describe_win32(87), "invalid parameter");
        assert_eq!(describe_win32(1168), "element not found");
        assert_eq!(describe_win32(9999), "win32 error");
    }

    #[test]
    fn io_error_exposes_its_source() {
        let err = MonitorError::from(io::Error::other("boom"));
        assert!(std::error::Error::source(&err).is_some());
    }
}
