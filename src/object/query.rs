//! Handle-level operations on one target process.
//!
//! Everything here needs `PROCESS_DUP_HANDLE` on the target: a handle owned by another process
//! can only be inspected or closed after it has been duplicated into our own process. The
//! module exposes that through the [`HandleProbe`] trait so the scanner can be driven by fakes
//! on Linux.
//!
//! Nothing in this module panics on a Win32 failure: every call is mapped onto
//! [`HandleAccess`]/[`ProcessAccess`], and refusals are ordinary results (ADR 0004).
//!
//! On the host build only the stub implementation is reachable, which leaves the buffer-sizing
//! constants without a user — hence the module-wide `dead_code` exemption.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::object::types::{HandleAccess, ObjectKind, ProcessAccess};
use crate::security::access;

/// Buffer used for the first `NtQueryObject` attempt. Type names and mutex names are short, so
/// the retry path is the exception; it exists because the required size is not known up front.
const INITIAL_QUERY_BYTES: usize = 1024;

/// Upper bound on the query buffer. A name longer than this is not a mutex name and is reported
/// as [`HandleAccess::Unsupported`] rather than grown without limit.
const MAX_QUERY_BYTES: usize = 64 * 1024;

/// `OBJECT_INFORMATION_CLASS` values the crate has no constants for (ADR 0003, ADR 0005).
const OBJECT_NAME_INFORMATION_CLASS: i32 = 1;
const OBJECT_TYPE_INFORMATION_CLASS: i32 = 2;

/// Operations the scanner performs against a single target process.
///
/// The trait keeps the scanner free of Win32 and is the seam used by the Linux unit tests.
pub trait HandleProbe {
    /// Opens the process for handle duplication. Called once per pass.
    fn open_process(&mut self, pid: u32) -> ProcessAccess;

    /// Resolves the kind of object behind `handle_value`.
    ///
    /// `Err` carries why the type could not be resolved; `Ok(ObjectKind::Unknown)` means the
    /// type was read but is not one this tool understands.
    fn probe_type(&mut self, pid: u32, handle_value: usize) -> Result<ObjectKind, HandleAccess>;

    /// Reads the full object name behind `handle_value`.
    fn probe_name(&mut self, pid: u32, handle_value: usize) -> Result<String, HandleAccess>;

    /// Closes `handle_value` in the target process, dropping one reference to the object.
    fn close_handle(&mut self, pid: u32, handle_value: usize) -> HandleAccess;
}

/// Probe backed by `OpenProcess`/`DuplicateHandle`/`NtQueryObject`.
#[derive(Debug, Default)]
pub struct SystemHandleProbe {
    /// `(pid, process handle)`; the handle is closed when the probe is dropped or re-opened for
    /// another process.
    #[cfg(windows)]
    process: Option<(u32, OwnedHandle)>,
}

impl SystemHandleProbe {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(windows)]
mod native {
    use windows::Wdk::Foundation::{
        NtQueryObject, OBJECT_INFORMATION_CLASS, OBJECT_NAME_INFORMATION,
    };
    use windows::Win32::Foundation::{
        DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, UNICODE_STRING,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcess, PROCESS_DUP_HANDLE};

    use super::*;

    /// The policy constant in `security::access` must agree with the SDK's mask: it is what the
    /// access layer documents and classifies against, so a drift there would silently change the
    /// rights we ask for.
    const _: () = assert!(access::PROCESS_DUP_HANDLE == PROCESS_DUP_HANDLE.0);

    impl SystemHandleProbe {
        /// Duplicates a handle of the target process into ours.
        ///
        /// `close_source` selects between "give me a copy" (probing) and "move it here so I can
        /// drop it" (destruction).
        fn duplicate(
            &self,
            pid: u32,
            handle_value: usize,
            close_source: bool,
        ) -> Result<OwnedHandle, HandleAccess> {
            let Some((opened_pid, process)) = self.process.as_ref() else {
                return Err(HandleAccess::InvalidHandle);
            };
            if *opened_pid != pid {
                return Err(HandleAccess::InvalidHandle);
            }

            let options = if close_source {
                DUPLICATE_CLOSE_SOURCE
            } else {
                DUPLICATE_SAME_ACCESS
            };
            // `HANDLE` wraps a raw pointer, so the numeric handle value round-trips via `usize`.
            let source = HANDLE(handle_value as *mut core::ffi::c_void);
            let mut duplicate = HANDLE::default();
            match unsafe {
                DuplicateHandle(
                    process.0,
                    source,
                    GetCurrentProcess(),
                    &mut duplicate,
                    0,
                    false,
                    options,
                )
            } {
                Ok(()) => Ok(OwnedHandle(duplicate)),
                Err(err) => {
                    let classified = access::classify_handle_win32(win32_code(&err));
                    // A stale entry means either "the handle was closed or recycled" or "the
                    // whole process is gone". The two look identical from `DuplicateHandle`, so
                    // ask the process handle, which is still valid either way.
                    if classified == HandleAccess::InvalidHandle && process_exited(process.0) {
                        return Err(HandleAccess::ProcessExited);
                    }
                    Err(classified)
                }
            }
        }

        /// Runs `NtQueryObject` with `class`, growing the buffer on a size complaint.
        ///
        /// The buffer is a `Vec<u64>`: `NtQueryObject` requires 8-byte alignment, and a
        /// `Vec<u8>` backing reproduces the `misaligned pointer dereference` panic (ADR 0005).
        fn query(
            &self,
            handle: HANDLE,
            class: i32,
            what: &'static str,
        ) -> Result<Vec<u64>, HandleAccess> {
            let mut buffer = vec![0u64; INITIAL_QUERY_BYTES / size_of::<u64>()];
            loop {
                let bytes = buffer.len() * size_of::<u64>();
                let mut returned: u32 = 0;
                let status = unsafe {
                    NtQueryObject(
                        Some(handle),
                        OBJECT_INFORMATION_CLASS(class),
                        Some(buffer.as_mut_ptr().cast()),
                        bytes as u32,
                        Some(&mut returned),
                    )
                };
                let code = status.0;
                // `STATUS_BUFFER_OVERFLOW` is success-severity but means "truncated", so it has
                // to be treated as a size complaint, not as an answer.
                if status.is_ok() && code != access::STATUS_BUFFER_OVERFLOW {
                    return Ok(buffer);
                }
                let too_small = code == access::STATUS_INFO_LENGTH_MISMATCH
                    || code == access::STATUS_BUFFER_TOO_SMALL
                    || code == access::STATUS_BUFFER_OVERFLOW;
                if !too_small {
                    tracing::debug!(what, status = code, "object query failed");
                    return Err(access::classify_status(code));
                }
                let needed = (returned as usize).max(bytes.saturating_mul(2));
                if needed > MAX_QUERY_BYTES {
                    tracing::warn!(what, needed, "object query answer exceeds the buffer limit");
                    return Err(HandleAccess::Unsupported);
                }
                buffer = vec![0u64; needed.div_ceil(size_of::<u64>())];
            }
        }

        fn type_name(&self, handle: HANDLE) -> Result<String, HandleAccess> {
            let buffer = self.query(handle, OBJECT_TYPE_INFORMATION_CLASS, "object_type")?;
            // `OBJECT_TYPE_INFORMATION` starts with `TypeName`; the counters that follow are not
            // needed, so only the leading `UNICODE_STRING` is read.
            let string =
                unsafe { std::ptr::read_unaligned(buffer.as_ptr().cast::<UNICODE_STRING>()) };
            decode_unicode_string(&string)
        }

        fn object_name(&self, handle: HANDLE) -> Result<String, HandleAccess> {
            let buffer = self.query(handle, OBJECT_NAME_INFORMATION_CLASS, "object_name")?;
            let info = unsafe {
                std::ptr::read_unaligned(buffer.as_ptr().cast::<OBJECT_NAME_INFORMATION>())
            };
            decode_unicode_string(&info.Name)
        }
    }

    impl HandleProbe for SystemHandleProbe {
        fn open_process(&mut self, pid: u32) -> ProcessAccess {
            if self
                .process
                .as_ref()
                .is_some_and(|(opened, _)| *opened == pid)
            {
                return ProcessAccess::Opened;
            }
            // Dropping the previous handle first keeps at most one process handle alive.
            self.process = None;
            match unsafe { OpenProcess(PROCESS_DUP_HANDLE, false, pid) } {
                Ok(handle) => {
                    self.process = Some((pid, OwnedHandle(handle)));
                    ProcessAccess::Opened
                }
                Err(err) => access::classify_open_process(win32_code(&err)),
            }
        }

        fn probe_type(
            &mut self,
            pid: u32,
            handle_value: usize,
        ) -> Result<ObjectKind, HandleAccess> {
            let duplicate = self.duplicate(pid, handle_value, false)?;
            // `duplicate` closes the copy on drop, whatever the query answered.
            self.type_name(duplicate.0)
                .map(|name| ObjectKind::from_type_name(&name))
        }

        fn probe_name(&mut self, pid: u32, handle_value: usize) -> Result<String, HandleAccess> {
            let duplicate = self.duplicate(pid, handle_value, false)?;
            self.object_name(duplicate.0)
        }

        fn close_handle(&mut self, pid: u32, handle_value: usize) -> HandleAccess {
            // `DUPLICATE_CLOSE_SOURCE` closes the handle in the target process and hands the
            // reference to us; dropping the copy then removes the only reference we added.
            match self.duplicate(pid, handle_value, true) {
                Ok(duplicate) => {
                    drop(duplicate);
                    HandleAccess::Ok
                }
                Err(err) => err,
            }
        }
    }

    /// Copies a `UNICODE_STRING` into a `String`.
    ///
    /// `Length` is a byte count and excludes the terminator. It is validated before being
    /// trusted: a malformed answer must not be read past, and an odd length cannot be UTF-16.
    fn decode_unicode_string(string: &UNICODE_STRING) -> Result<String, HandleAccess> {
        let length = string.Length as usize;
        if length == 0 {
            return Ok(String::new());
        }
        if !length.is_multiple_of(2) || length > MAX_QUERY_BYTES || string.Buffer.is_null() {
            return Err(HandleAccess::Unsupported);
        }
        let units = unsafe { std::slice::from_raw_parts(string.Buffer.0, length / 2) };
        Ok(String::from_utf16_lossy(units))
    }

    /// Translates a `windows::core::Error` into a plain Win32 code.
    fn win32_code(err: &windows::core::Error) -> u32 {
        windows::Win32::Foundation::WIN32_ERROR::from_error(err)
            .map(|code| code.0)
            .unwrap_or_else(|| err.code().0 as u32)
    }

    /// Reports whether the process behind `process` has exited.
    ///
    /// A signalled process handle stays valid after exit, so a zero-timeout wait is the cheap way
    /// to tell "this handle went stale" from "the owner is gone". Only called on the error path.
    fn process_exited(process: HANDLE) -> bool {
        use windows::Win32::Foundation::WAIT_OBJECT_0;
        use windows::Win32::System::Threading::WaitForSingleObject;

        // `unsafe` blocks at statement position are parsed as statements, so the comparison needs
        // the explicit parentheses.
        (unsafe { WaitForSingleObject(process, 0) }) == WAIT_OBJECT_0
    }
}

/// Closes a Win32 handle on drop, including the paths where a query failed.
#[cfg(windows)]
#[derive(Debug)]
struct OwnedHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.0) };
    }
}

/// Lets the probe be moved into the worker thread that runs a pass.
///
/// SAFETY: a `HANDLE` is a kernel handle value, and the probe is neither `Clone` nor `Sync`, so
/// it is owned by exactly one thread at a time; `Send` only allows moving that ownership into
/// the pass thread, which is where every call on it happens. No handle is ever used from two
/// threads at once.
#[cfg(windows)]
unsafe impl Send for SystemHandleProbe {}

/// Stub for host builds: no process can be opened, so every probe reports "not supported".
#[cfg(not(windows))]
impl HandleProbe for SystemHandleProbe {
    fn open_process(&mut self, _pid: u32) -> ProcessAccess {
        ProcessAccess::Denied(access::ERROR_NOT_SUPPORTED)
    }

    fn probe_type(&mut self, _pid: u32, _handle_value: usize) -> Result<ObjectKind, HandleAccess> {
        Err(HandleAccess::Failed(access::STATUS_NOT_IMPLEMENTED))
    }

    fn probe_name(&mut self, _pid: u32, _handle_value: usize) -> Result<String, HandleAccess> {
        Err(HandleAccess::Failed(access::STATUS_NOT_IMPLEMENTED))
    }

    fn close_handle(&mut self, _pid: u32, _handle_value: usize) -> HandleAccess {
        HandleAccess::Failed(access::STATUS_NOT_IMPLEMENTED)
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn host_stub_refuses_to_open_any_process() {
        let mut probe = SystemHandleProbe::new();
        assert_eq!(
            probe.open_process(4),
            ProcessAccess::Denied(access::ERROR_NOT_SUPPORTED)
        );
    }

    #[test]
    fn host_stub_reports_probes_as_not_implemented() {
        let mut probe = SystemHandleProbe::new();
        assert_eq!(
            probe.probe_type(4, 0x10),
            Err(HandleAccess::Failed(access::STATUS_NOT_IMPLEMENTED))
        );
        assert_eq!(
            probe.probe_name(4, 0x10),
            Err(HandleAccess::Failed(access::STATUS_NOT_IMPLEMENTED))
        );
        assert_eq!(
            probe.close_handle(4, 0x10),
            HandleAccess::Failed(access::STATUS_NOT_IMPLEMENTED)
        );
    }
}
