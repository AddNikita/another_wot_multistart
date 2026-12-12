//! Polling implementation of [`ProcessEventSource`].
//!
//! A tick enumerates the process list with Toolhelp32, keeps the entries whose image name
//! matches [`crate::config::GAMES`], resolves an identity for each survivor, and diffs the
//! result against the identities reported earlier.

use std::collections::HashSet;
use std::ffi::OsString;

use tracing::{debug, warn};

use super::{ProcessEvent, ProcessEventSource, ProcessSnapshot};
use crate::config::match_game;
use crate::error::MonitorError;
use crate::identity::{ProcessIdentity, SeenSet, StartTime};

/// [`ProcessEventSource`] backed by periodic Toolhelp32 snapshots.
#[derive(Debug, Default)]
pub struct PollingProcessSource {
    seen: SeenSet,
    /// PIDs already reported as inaccessible, so a persistent denial is logged once.
    warned: HashSet<u32>,
}

impl PollingProcessSource {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of instances currently tracked.
    pub fn tracked(&self) -> usize {
        self.seen.len()
    }

    fn collect_targets(&mut self) -> Result<Vec<ProcessSnapshot>, MonitorError> {
        let processes = enumerate_processes()?;
        let mut targets = Vec::new();
        let mut still_failing = HashSet::new();

        for (pid, image_name) in processes {
            if match_game(&image_name).is_none() {
                continue;
            }
            match query_identity(pid) {
                Ok(identity) if identity.is_usable() => {
                    targets.push(ProcessSnapshot {
                        identity,
                        image_name,
                    });
                }
                Ok(_) => {
                    if self.warned.insert(pid) {
                        warn!(pid, "process identity unavailable: creation time unknown");
                    }
                    still_failing.insert(pid);
                }
                // Exiting right after the snapshot is an ordinary race, not an access fault.
                Err(err) if err.is_process_gone() => {
                    debug!(pid, "process vanished during the tick; ignored");
                }
                Err(err) => {
                    if self.warned.insert(pid) {
                        warn!(pid, error = %err, "process access denied; instance ignored");
                    }
                    still_failing.insert(pid);
                }
            }
        }

        // Forget PIDs that recovered or disappeared, so a later instance with a reused PID
        // gets its own (single) warning instead of staying silent forever.
        self.warned.retain(|pid| still_failing.contains(pid));

        targets.sort_by_key(|snapshot| snapshot.identity.pid);
        Ok(targets)
    }
}

impl ProcessEventSource for PollingProcessSource {
    fn initial(&mut self) -> Result<Vec<ProcessSnapshot>, MonitorError> {
        let targets = self.collect_targets()?;
        for snapshot in &targets {
            self.seen.observe(snapshot.identity);
        }
        debug!(
            count = targets.len(),
            "initial process enumeration finished"
        );
        Ok(targets)
    }

    fn next(&mut self) -> Result<Vec<ProcessEvent>, MonitorError> {
        let targets = self.collect_targets()?;
        let live: HashSet<ProcessIdentity> =
            targets.iter().map(|snapshot| snapshot.identity).collect();

        let mut events = Vec::new();
        for snapshot in targets {
            if self.seen.observe(snapshot.identity) {
                events.push(ProcessEvent::Started(snapshot));
            }
        }
        for gone in self.seen.forget_missing(|identity| live.contains(identity)) {
            events.push(ProcessEvent::Exited(gone));
        }
        Ok(events)
    }
}

/// Reads the identity of a running process.
///
/// Used both by the poll loop and by delayed tasks that must confirm the instance they were
/// scheduled for still exists.
#[cfg(windows)]
pub fn query_identity(pid: u32) -> Result<ProcessIdentity, MonitorError> {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map_err(|err| process_error(pid, "OpenProcess", &err))?;
    let handle = OwnedHandle(handle);

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
        .map_err(|err| process_error(pid, "GetProcessTimes", &err))?;

    // FILETIME counts 100-ns intervals since 1601-01-01; keeping the raw tick avoids any
    // conversion and matches what Windows itself compares.
    let ticks = (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
    Ok(ProcessIdentity {
        pid,
        start: StartTime::Ticks(ticks),
    })
}

/// Stub for host builds: the process API is unavailable, so no instance is identifiable.
#[cfg(not(windows))]
pub fn query_identity(pid: u32) -> Result<ProcessIdentity, MonitorError> {
    Ok(ProcessIdentity {
        pid,
        start: StartTime::Unknown,
    })
}

/// Lists `(pid, image name)` for every process visible to the current user.
#[cfg(windows)]
fn enumerate_processes() -> Result<Vec<(u32, OsString)>, MonitorError> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
        .map_err(|err| snapshot_error("CreateToolhelp32Snapshot", &err))?;
    let _snapshot = OwnedHandle(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    let mut processes = Vec::new();
    unsafe { Process32FirstW(snapshot, &mut entry) }
        .map_err(|err| snapshot_error("Process32FirstW", &err))?;
    loop {
        let name: OsString = String::from_utf16_lossy(trim_nul(&entry.szExeFile)).into();
        processes.push((entry.th32ProcessID, name));

        match unsafe { Process32NextW(snapshot, &mut entry) } {
            Ok(()) => {}
            // ERROR_NO_MORE_FILES is how a fully walked snapshot reports its end.
            Err(err)
                if win32_code(&err) == windows::Win32::Foundation::ERROR_NO_MORE_FILES.0 as i32 =>
            {
                break;
            }
            Err(err) => return Err(snapshot_error("Process32NextW", &err)),
        }
    }
    Ok(processes)
}

/// Stub for host builds: nothing is discoverable without Win32.
#[cfg(not(windows))]
fn enumerate_processes() -> Result<Vec<(u32, OsString)>, MonitorError> {
    Ok(Vec::new())
}

#[cfg(windows)]
fn trim_nul(buffer: &[u16]) -> &[u16] {
    let len = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    &buffer[..len]
}

/// Closes a Win32 handle on drop, including the early-return paths of a tick.
#[cfg(windows)]
struct OwnedHandle(windows::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        let _ = unsafe { windows::Win32::Foundation::CloseHandle(self.0) };
    }
}

#[cfg(windows)]
fn win32_code(err: &windows::core::Error) -> i32 {
    windows::Win32::Foundation::WIN32_ERROR::from_error(err)
        .map(|code| code.0 as i32)
        .unwrap_or_else(|| err.code().0)
}

#[cfg(windows)]
fn snapshot_error(operation: &'static str, err: &windows::core::Error) -> MonitorError {
    // Only the numeric code is kept: `err.message()` goes through `FormatMessage`, which
    // returns text in the operating system's display language and produced Cyrillic log lines
    // on a Russian Windows. The code is locale-independent and is what a bug report needs.
    MonitorError::snapshot(operation, win32_code(err))
}

#[cfg(windows)]
fn process_error(pid: u32, operation: &'static str, err: &windows::core::Error) -> MonitorError {
    MonitorError::process(pid, operation, win32_code(err))
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn host_stub_reports_no_processes() {
        let mut source = PollingProcessSource::new();
        assert!(source.initial().expect("initial stub").is_empty());
        assert!(source.next().expect("next stub").is_empty());
        assert_eq!(source.tracked(), 0);
    }

    #[test]
    fn host_stub_cannot_identify_a_process() {
        let identity = query_identity(4).expect("stub identity");
        assert_eq!(identity.pid, 4);
        assert!(!identity.is_usable());
    }
}
