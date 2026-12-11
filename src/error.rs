//! Infrastructure errors produced while watching the process list.
//!
//! These are *not* domain results: access decisions for individual objects live in
//! `object::types` and are modelled as data, not as errors.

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
        message: String,
    },
    /// A single process could not be inspected.
    Process {
        pid: u32,
        operation: &'static str,
        code: i32,
        message: String,
    },
    /// Anything that is not a Win32 call failure (thread spawn, file I/O in tests).
    Io(io::Error),
}

impl MonitorError {
    /// Builds a [`MonitorError::Snapshot`] from a Win32 error.
    pub fn snapshot(operation: &'static str, code: i32, message: impl Into<String>) -> Self {
        Self::Snapshot {
            operation,
            code,
            message: message.into(),
        }
    }

    /// Builds a [`MonitorError::Process`] from a Win32 error.
    pub fn process(
        pid: u32,
        operation: &'static str,
        code: i32,
        message: impl Into<String>,
    ) -> Self {
        Self::Process {
            pid,
            operation,
            code,
            message: message.into(),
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

impl fmt::Display for MonitorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Snapshot {
                operation,
                code,
                message,
            } => write!(f, "{operation} failed: 0x{code:08X} {message}"),
            Self::Process {
                pid,
                operation,
                code,
                message,
            } => write!(
                f,
                "{operation} failed for pid {pid}: 0x{code:08X} {message}"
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
        assert!(
            MonitorError::process(10, "OpenProcess", 87, "invalid parameter").is_process_gone()
        );
        assert!(MonitorError::process(10, "GetProcessTimes", 1168, "not found").is_process_gone());
    }

    #[test]
    fn access_denied_is_a_fault() {
        let denied = MonitorError::process(10, "OpenProcess", 5, "access denied");
        assert!(!denied.is_process_gone());
    }

    #[test]
    fn snapshot_and_io_errors_are_never_process_gone() {
        assert!(
            !MonitorError::snapshot("CreateToolhelp32Snapshot", 87, "invalid parameter")
                .is_process_gone()
        );
        assert!(!MonitorError::from(io::Error::other("boom")).is_process_gone());
    }

    #[test]
    fn display_carries_operation_pid_and_raw_code() {
        let err = MonitorError::process(4242, "OpenProcess", 5, "access denied");
        let text = err.to_string();
        assert!(text.contains("OpenProcess"), "{text}");
        assert!(text.contains("4242"), "{text}");
        assert!(text.contains("0x00000005"), "{text}");
    }

    #[test]
    fn io_error_exposes_its_source() {
        let err = MonitorError::from(io::Error::other("boom"));
        assert!(std::error::Error::source(&err).is_some());
    }
}
