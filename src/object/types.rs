//! Domain model of the mutex destroyer.
//!
//! Nothing here touches Win32: these are plain data types so that host builds (`cargo test`
//! without `--target`) can construct and assert on them, and so the scanner can be driven by
//! fakes on Linux. The types are the public contract consumed by `main.rs`.

use std::time::Duration;

/// Kind of kernel object behind one handle-table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    /// A `Mutant` — a Win32 named mutex. The only kind this tool acts on.
    Mutant,
    /// Some other object type (`File`, `Event`, `Section`, ...).
    Other,
    /// The type could not be resolved; such an entry is never treated as a mutant.
    Unknown,
}

impl ObjectKind {
    /// Classifies the `TypeName` returned by `NtQueryObject(ObjectTypeInformation)`.
    ///
    /// The classification is by *name*, not by the numeric `ObjectTypeIndex`: the index is
    /// not stable across OS boots and hardcoding it is forbidden (ADR 0003).
    pub fn from_type_name(name: &str) -> Self {
        if name.eq_ignore_ascii_case("Mutant") {
            Self::Mutant
        } else if name.is_empty() {
            Self::Unknown
        } else {
            Self::Other
        }
    }
}

/// Result of opening the target process for handle duplication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessAccess {
    /// `OpenProcess(PROCESS_DUP_HANDLE)` succeeded.
    Opened,
    /// The pass could not get at the process' handles. `code` is the raw code of the failing
    /// call, in that call's own code space: a Win32 error from `OpenProcess`,
    /// `ERROR_NOT_SUPPORTED` on a host build, `ERROR_TIMEOUT` when the pass was abandoned by the
    /// watchdog, or — when the handle-table snapshot failed before the process was even opened —
    /// that `NTSTATUS` widened to `u32`. The authoritative code for a snapshot failure is the
    /// `NTSTATUS` inside [`DestroyStatus::Failed`].
    Denied(u32),
    /// The process does not exist (any more).
    Exited,
}

/// Result of one handle-level operation (`DuplicateHandle`, `NtQueryObject`, `CloseHandle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleAccess {
    /// The call succeeded.
    Ok,
    /// Access was refused; `code` is the Win32 error (`ERROR_ACCESS_DENIED` in practice).
    Denied(u32),
    /// The handle vanished or was recycled between the snapshot and the call.
    InvalidHandle,
    /// The owning process exited.
    ProcessExited,
    /// The Native API answered in a shape this code does not understand.
    Unsupported,
    /// Any other failure, as the raw code of the failing call: an `NTSTATUS` from the Native
    /// API, a Win32 error from `DuplicateHandle`/`CloseHandle`.
    Failed(i32),
}

/// One confirmed mutant: a handle of type `Mutant` whose name matches the requested pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutantInfo {
    /// Process that owns the handle.
    pub owner_pid: u32,
    /// Handle value; meaningful only inside [`MutantInfo::owner_pid`].
    pub handle_value: usize,
    /// Full object name as reported by the Object Manager
    /// (`\Sessions\1\BaseNamedObjects\wgc_game_mtx_...`).
    pub full_name: String,
    /// How the name was obtained.
    ///
    /// Every reported finding carries [`HandleAccess::Ok`]: an entry whose name could not be
    /// read is never reported, because the name is the only evidence that this mutant is the
    /// one to destroy. A mutant with an unreadable name is counted in
    /// [`ScanOutcome::denied_handles`] and logged instead.
    pub access: HandleAccess,
}

/// Everything one scan pass observed, including the partial results of a failed pass.
#[derive(Clone, Debug)]
pub struct ScanOutcome {
    /// Confirmed matches, in table order. Empty is not proof of absence — see `denied_handles`
    /// and `stalled`.
    pub findings: Vec<MutantInfo>,
    /// Whether the target process could be opened at all.
    pub process_access: ProcessAccess,
    /// Entries whose probe was refused with `ACCESS_DENIED` — the larger of what the discovery
    /// and the verification snapshots saw. Other probe failures are logged but not counted here.
    pub denied_handles: usize,
    /// The pass did not finish within its budget and its worker thread was abandoned.
    pub stalled: bool,
    /// Wall-clock time the pass spent, or the budget when it stalled.
    pub elapsed: Duration,
}

/// Verdict of one destroy pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestroyStatus {
    /// No handle matching the pattern remains in the target process.
    Destroyed,
    /// The target process holds no handle matching the pattern.
    NotFound,
    /// Handles were closed, but a matching handle is still there — a refused close, or a second
    /// handle on the same object.
    StillPresent,
    /// The target process could not be opened for handle duplication, so nothing was attempted.
    AccessDenied,
    /// The target process exited before the pass could finish.
    ProcessExited,
    /// The pass could not run or could not be verified; payload is the raw `NTSTATUS`
    /// (`STATUS_TIMEOUT` when the pass was abandoned by the watchdog).
    Failed(i32),
}

/// Result of [`crate::object::destroy_mutex_for`].
#[derive(Clone, Debug)]
pub struct DestroyOutcome {
    /// Handles the pass tried to close.
    pub attempted: usize,
    /// Handles the pass closed successfully.
    pub destroyed: usize,
    pub status: DestroyStatus,
    /// The discovery snapshot: what the pass found before touching anything.
    ///
    /// `findings` therefore lists the handles that were targeted, not the ones still present —
    /// [`DestroyStatus`] answers that question. `process_access` describes the discovery pass;
    /// `denied_handles` also accounts for refusals seen by the verification snapshot.
    pub scan: ScanOutcome,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutant_type_is_recognised_regardless_of_case() {
        assert_eq!(ObjectKind::from_type_name("Mutant"), ObjectKind::Mutant);
        assert_eq!(ObjectKind::from_type_name("MUTANT"), ObjectKind::Mutant);
    }

    #[test]
    fn other_types_and_empty_names_are_not_mutants() {
        assert_eq!(ObjectKind::from_type_name("File"), ObjectKind::Other);
        assert_eq!(ObjectKind::from_type_name("Event"), ObjectKind::Other);
        assert_eq!(ObjectKind::from_type_name(""), ObjectKind::Unknown);
    }
}
