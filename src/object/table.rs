//! Global snapshot of the system handle table.
//!
//! Windows has no API that enumerates the handle table of a single process, so the snapshot is
//! always system-wide and a pass narrows it down by `UniqueProcessId` before touching any
//! process (ADR 0003). This module only *reads* the table: it never opens a process and never
//! queries an object.
//!
//! The structures involved are not part of the documented Win32 ABI and are absent from
//! `windows` 0.101, so their layout is declared here and every read is clamped by the number of
//! bytes the kernel actually returned. The raw layout is only reachable on Windows, or from the
//! host tests that decode a hand-built buffer — hence the module-wide `dead_code` exemption on
//! the other targets.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::security::access;

/// `SystemExtendedHandleInformation`. The crate has no constant for this class.
const SYSTEM_EXTENDED_HANDLE_INFORMATION: i32 = 64;

/// First size tried for the snapshot buffer.
///
/// A desktop has on the order of 10^5 handles, which at 40 bytes each is a few megabytes; 4 MiB
/// covers that in one call, and the growth loop handles the rest.
const INITIAL_SNAPSHOT_BYTES: usize = 4 << 20;

/// Upper bound on the buffer. Growing past this means the reported length is not credible, and
/// continuing would only allocate without bound.
const MAX_SNAPSHOT_BYTES: usize = 256 << 20;

/// How many times the buffer is grown before the snapshot is given up.
const MAX_ATTEMPTS: usize = 4;

/// One handle-table entry, reduced to what a pass needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    /// Process whose handle table owns the entry.
    pub owner_pid: u32,
    /// Handle value; meaningful only inside [`HandleEntry::owner_pid`].
    pub handle_value: usize,
    /// Index into the kernel object-type table.
    ///
    /// It is stable only within one boot, so it is used as a cache key and never compared
    /// against a hardcoded number (ADR 0003).
    pub type_index: u16,
    /// Access mask the owner was granted on the object.
    pub granted_access: u32,
}

/// Source of handle-table snapshots.
///
/// The trait is the seam between the platform call and the pass, so the pass can be exercised
/// on the Linux host with a scripted table.
pub trait HandleTable {
    /// Returns every handle of every process.
    ///
    /// The error is the raw `NTSTATUS`: a failed snapshot is the one failure that leaves a pass
    /// with no data at all, so it is reported as a code rather than as an empty table.
    fn snapshot(&mut self) -> Result<Vec<HandleEntry>, i32>;
}

/// `SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX`, 40 bytes on x64.
///
/// Declared in full even though only three fields are read: the entries are contiguous, so the
/// stride must match the kernel's layout exactly.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct SystemHandleTableEntryInfoEx {
    /// Kernel object address. Always 0 under Wine (a FIXME in ntdll), which is why it is not
    /// used for anything — see ADR 0003.
    object: *mut core::ffi::c_void,
    unique_process_id: usize,
    handle_value: usize,
    granted_access: u32,
    creator_back_trace_index: u16,
    object_type_index: u16,
    handle_attributes: u32,
    reserved: u32,
}

/// Header of `SYSTEM_HANDLE_INFORMATION_EX`: `NumberOfHandles`, `Reserved`, then the entries.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct SystemHandleInformationEx {
    number_of_handles: usize,
    reserved: usize,
}

const ENTRY_BYTES: usize = size_of::<SystemHandleTableEntryInfoEx>();
const HEADER_BYTES: usize = size_of::<SystemHandleInformationEx>();

/// The x64 layout the decoder relies on, checked at compile time rather than trusted.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(ENTRY_BYTES == 40);
    assert!(HEADER_BYTES == 16);
};

/// System-wide snapshot source backed by `NtQuerySystemInformation`.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct SystemHandleTable {
    /// Reused between snapshots so a repeated pass does not re-grow the buffer from scratch.
    buffer: Vec<u64>,
}

#[cfg(windows)]
impl SystemHandleTable {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(windows)]
impl HandleTable for SystemHandleTable {
    fn snapshot(&mut self) -> Result<Vec<HandleEntry>, i32> {
        use windows::Wdk::System::SystemInformation::{
            NtQuerySystemInformation, SYSTEM_INFORMATION_CLASS,
        };

        let class = SYSTEM_INFORMATION_CLASS(SYSTEM_EXTENDED_HANDLE_INFORMATION);
        let mut wanted = INITIAL_SNAPSHOT_BYTES;
        let mut last_status = access::STATUS_INFO_LENGTH_MISMATCH;

        for _ in 0..MAX_ATTEMPTS {
            // A `Vec<u64>` backing keeps the buffer 8-byte aligned, which the structures require.
            let words = wanted.div_ceil(size_of::<u64>()).max(1);
            self.buffer.clear();
            self.buffer.resize(words, 0);
            let length = (self.buffer.len() * size_of::<u64>()).min(u32::MAX as usize) as u32;

            let mut returned = 0u32;
            let status = unsafe {
                NtQuerySystemInformation(
                    class,
                    self.buffer.as_mut_ptr().cast(),
                    length,
                    &mut returned,
                )
            };
            let code = status.0;

            // `STATUS_BUFFER_OVERFLOW` is success-severity: the data present is valid but
            // truncated, and the decoder already clamps to the bytes that fit.
            if code == 0 || code == access::STATUS_BUFFER_OVERFLOW {
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        self.buffer.as_ptr().cast::<u8>(),
                        self.buffer.len() * size_of::<u64>(),
                    )
                };
                return parse_snapshot(bytes);
            }
            if code != access::STATUS_INFO_LENGTH_MISMATCH
                && code != access::STATUS_BUFFER_TOO_SMALL
            {
                return Err(code);
            }

            last_status = code;
            // `ReturnLength` carries the required size; doubling absorbs growth between the two
            // calls. When the kernel does not report it, the buffer still doubles.
            let next = (returned as usize)
                .max(wanted.saturating_mul(2))
                .min(MAX_SNAPSHOT_BYTES);
            if next <= wanted {
                return Err(last_status);
            }
            wanted = next;
        }
        Err(last_status)
    }
}

/// Stub for host builds: there is no handle table to snapshot without Win32.
#[cfg(not(windows))]
#[derive(Debug, Default)]
pub struct SystemHandleTable;

#[cfg(not(windows))]
impl SystemHandleTable {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl HandleTable for SystemHandleTable {
    fn snapshot(&mut self) -> Result<Vec<HandleEntry>, i32> {
        Err(access::STATUS_NOT_IMPLEMENTED)
    }
}

/// Decodes a raw `SYSTEM_HANDLE_INFORMATION_EX` buffer.
///
/// Kept free of Win32 so it is covered by host tests: the layout is the fragile part, and a
/// wrong decode would show up as "no mutex found" rather than as a crash.
///
/// Every read is clamped: `NumberOfHandles` is trusted only up to the bytes actually returned,
/// and a short buffer yields an error instead of an out-of-bounds read.
fn parse_snapshot(bytes: &[u8]) -> Result<Vec<HandleEntry>, i32> {
    if bytes.len() < HEADER_BYTES {
        return Err(access::STATUS_BUFFER_TOO_SMALL);
    }

    // SAFETY: the slice is at least `HEADER_BYTES` long, and `read_unaligned` imposes no
    // alignment requirement on the source.
    let header =
        unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<SystemHandleInformationEx>()) };
    let available = (bytes.len() - HEADER_BYTES) / ENTRY_BYTES;
    let count = header.number_of_handles.min(available);

    let mut entries = Vec::with_capacity(count);
    for index in 0..count {
        let offset = HEADER_BYTES + index * ENTRY_BYTES;
        // SAFETY: `offset + ENTRY_BYTES <= bytes.len()` by the bound on `count`.
        let raw = unsafe {
            std::ptr::read_unaligned(
                bytes
                    .as_ptr()
                    .add(offset)
                    .cast::<SystemHandleTableEntryInfoEx>(),
            )
        };
        entries.push(HandleEntry {
            owner_pid: raw.unique_process_id as u32,
            handle_value: raw.handle_value,
            type_index: raw.object_type_index,
            granted_access: raw.granted_access,
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serialises `entries` into the layout the kernel uses, as `u64` words.
    fn encode(entries: &[(u32, usize, u16, u32)], declared: Option<usize>) -> Vec<u64> {
        let total = HEADER_BYTES + entries.len() * ENTRY_BYTES;
        let mut words = vec![0u64; total.div_ceil(size_of::<u64>())];
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 8)
        };

        let header = SystemHandleInformationEx {
            number_of_handles: declared.unwrap_or(entries.len()),
            reserved: 0,
        };
        // SAFETY: `bytes` is at least `HEADER_BYTES` long.
        unsafe {
            std::ptr::write_unaligned(
                bytes.as_mut_ptr().cast::<SystemHandleInformationEx>(),
                header,
            );
        }
        for (index, (pid, handle, type_index, granted)) in entries.iter().enumerate() {
            let raw = SystemHandleTableEntryInfoEx {
                object: std::ptr::null_mut(),
                unique_process_id: *pid as usize,
                handle_value: *handle,
                granted_access: *granted,
                creator_back_trace_index: 0,
                object_type_index: *type_index,
                handle_attributes: 0,
                reserved: 0,
            };
            // SAFETY: the entry lies inside the buffer by construction.
            unsafe {
                std::ptr::write_unaligned(
                    bytes
                        .as_mut_ptr()
                        .add(HEADER_BYTES + index * ENTRY_BYTES)
                        .cast::<SystemHandleTableEntryInfoEx>(),
                    raw,
                );
            }
        }
        words
    }

    fn decode(words: &[u64]) -> Result<Vec<HandleEntry>, i32> {
        // SAFETY: `u64` is plain data, so the words can be viewed as bytes.
        let bytes =
            unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) };
        parse_snapshot(bytes)
    }

    #[test]
    fn entries_are_decoded_in_order() {
        let words = encode(&[(4, 0x10, 1, 0x1f0001), (1234, 0x24, 7, 0x100000)], None);
        let entries = decode(&words).expect("a well-formed buffer must decode");

        assert_eq!(
            entries,
            vec![
                HandleEntry {
                    owner_pid: 4,
                    handle_value: 0x10,
                    type_index: 1,
                    granted_access: 0x1f0001,
                },
                HandleEntry {
                    owner_pid: 1234,
                    handle_value: 0x24,
                    type_index: 7,
                    granted_access: 0x100000,
                },
            ]
        );
    }

    #[test]
    fn a_truncated_header_is_rejected_instead_of_read() {
        assert_eq!(decode(&[]), Err(access::STATUS_BUFFER_TOO_SMALL));
        assert_eq!(decode(&[0u64]), Err(access::STATUS_BUFFER_TOO_SMALL));
    }

    #[test]
    fn a_header_without_entries_yields_nothing() {
        let words = encode(&[], None);
        assert!(decode(&words).expect("header only").is_empty());
    }

    #[test]
    fn a_count_beyond_the_buffer_is_clamped() {
        // The kernel claims three entries but the buffer only holds one.
        let words = encode(&[(1, 2, 3, 4)], Some(3));
        let entries = decode(&words).expect("a short buffer must be clamped, not rejected");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].owner_pid, 1);
    }

    #[test]
    fn a_trailing_partial_entry_is_ignored() {
        let mut words = encode(&[(1, 2, 3, 4), (5, 6, 7, 8)], None);
        // Drop the last two words so the second entry no longer fits.
        words.truncate(words.len() - 2);
        let entries = decode(&words).expect("a partial trailing entry must be ignored");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].owner_pid, 1);
    }
}
