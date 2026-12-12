//! Orchestration of one destroy pass.
//!
//! A pass is: snapshot the global handle table, keep the entries of the target process, resolve
//! the object type per `ObjectTypeIndex` (cached for the pass), read the name only for
//! `Mutant`s, close every handle whose name matches the pattern, then take a second snapshot to
//! prove the handles are gone.
//!
//! Two traits carry the platform work — [`HandleTable`] and [`HandleProbe`] — so this module is
//! free of Win32 and its tests run on the Linux host. The pass itself is wrapped in a watchdog
//! ([`destroy_mutex_for`]) because `NtQueryObject` may never return (ADR 0005).

use std::collections::HashMap;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use crate::object::query::{HandleProbe, SystemHandleProbe};
use crate::object::table::{HandleTable, SystemHandleTable};
use crate::object::types::{
    DestroyOutcome, DestroyStatus, HandleAccess, MutantInfo, ObjectKind, ProcessAccess, ScanOutcome,
};
use crate::security::access;

/// Name of the worker thread, so a stalled pass is identifiable in a thread dump.
const WORKER_THREAD_PREFIX: &str = "mutex-destroy";

/// Destroys every handle of `pid` whose object name contains any of `patterns`,
/// case-insensitively.
///
/// All patterns are matched in one pass over a single table snapshot: the snapshot is the
/// expensive fixed cost, and testing another fragment against a name that has already been read
/// is free. Matching several names therefore costs no more than matching one.
///
/// This is the only entry point `main.rs` needs. It never panics and never returns an error
/// type: a refusal is a [`DestroyStatus`], and the mutex is *not* re-created — the object
/// disappears once its last handle is closed.
///
/// `budget` bounds the whole pass, including the verification snapshot. A pass that exceeds it
/// is abandoned: the worker thread is detached (never terminated, see ADR 0005), the result
/// reports [`ScanOutcome::stalled`] and [`DestroyStatus::Failed`] with `STATUS_TIMEOUT`.
pub fn destroy_mutex_for(pid: u32, patterns: &[&str], budget: Duration) -> DestroyOutcome {
    destroy_with(
        SystemHandleTable::new(),
        SystemHandleProbe::new(),
        pid,
        patterns,
        budget,
    )
}

/// [`destroy_mutex_for`] over injected seams.
///
/// Takes the table and the probe by value because the pass owns them for its whole life: a
/// stalled worker keeps them until the stuck call returns, and nothing is shared with the next
/// pass (ADR 0005). The parameters are what make the watchdog testable on the host.
fn destroy_with<T, P>(
    table: T,
    probe: P,
    pid: u32,
    patterns: &[&str],
    budget: Duration,
) -> DestroyOutcome
where
    T: HandleTable + Send + 'static,
    P: HandleProbe + Send + 'static,
{
    let (sender, receiver) = mpsc::channel();
    let owned_patterns: Vec<String> = patterns
        .iter()
        .map(|pattern| pattern.to_lowercase())
        .collect();

    let worker = std::thread::Builder::new()
        .name(format!("{WORKER_THREAD_PREFIX}-{pid}"))
        .spawn(move || {
            let mut table = table;
            let mut probe = probe;
            let outcome = run_pass(&mut table, &mut probe, pid, &owned_patterns);
            // The watchdog may already have given up; a closed channel is not an error here.
            let _ = sender.send(outcome);
        });

    let worker = match worker {
        Ok(worker) => worker,
        Err(err) => {
            warn!(pid, error = %err, "mutex destroy thread could not be started");
            return failed_outcome(
                DestroyStatus::Failed(access::STATUS_UNSUCCESSFUL),
                ProcessAccess::Denied(access::ERROR_GEN_FAILURE),
                Duration::ZERO,
                false,
            );
        }
    };

    match receiver.recv_timeout(budget) {
        Ok(outcome) => {
            // The pass finished, so the worker is about to exit; joining is cheap and keeps the
            // thread from lingering. A join error only means it already exited.
            let _ = worker.join();
            outcome
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // Deliberately dropped, not joined: the thread is stuck inside a Win32 call that
            // cannot be cancelled, and `TerminateThread` on a Rust thread is undefined
            // behaviour. It owns all of its resources (table buffer, duplicated handles) and
            // leaks them until the call returns; nothing is shared with the next pass.
            drop(worker);
            warn!(
                pid,
                budget_ms = budget.as_millis() as u64,
                "mutex destroy pass stalled; worker thread abandoned"
            );
            failed_outcome(
                DestroyStatus::Failed(access::STATUS_TIMEOUT),
                ProcessAccess::Denied(access::ERROR_TIMEOUT),
                budget,
                true,
            )
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            warn!(pid, "mutex destroy worker exited without a result");
            let _ = worker.join();
            failed_outcome(
                DestroyStatus::Failed(access::STATUS_UNSUCCESSFUL),
                ProcessAccess::Denied(access::ERROR_GEN_FAILURE),
                Duration::ZERO,
                false,
            )
        }
    }
}

/// One complete pass: find, close, verify.
///
/// Generic over the two seams so the Linux unit tests can script every step.
fn run_pass<T, P>(table: &mut T, probe: &mut P, pid: u32, patterns: &[String]) -> DestroyOutcome
where
    T: HandleTable,
    P: HandleProbe,
{
    let started = Instant::now();

    let found = match scan_once(table, probe, pid, patterns) {
        Ok(outcome) => outcome,
        Err(status) => {
            warn!(
                pid,
                status, "handle table snapshot failed; destroy pass not attempted"
            );
            return DestroyOutcome {
                attempted: 0,
                destroyed: 0,
                status: DestroyStatus::Failed(status),
                scan: ScanOutcome {
                    findings: Vec::new(),
                    process_access: ProcessAccess::Denied(status as u32),
                    denied_handles: 0,
                    stalled: false,
                    elapsed: started.elapsed(),
                },
            };
        }
    };

    // A process that cannot be opened makes every later step meaningless.
    match found.process_access {
        ProcessAccess::Opened => {}
        ProcessAccess::Exited => {
            info!(pid, "destroy pass skipped: process exited");
            return finish(found, 0, 0, DestroyStatus::ProcessExited, started);
        }
        ProcessAccess::Denied(code) if code == access::ERROR_NOT_SUPPORTED => {
            // Host builds have no handle table at all; reporting "access denied" would be a lie.
            return finish(
                found,
                0,
                0,
                DestroyStatus::Failed(access::STATUS_NOT_IMPLEMENTED),
                started,
            );
        }
        ProcessAccess::Denied(code) => {
            info!(pid, code, "destroy pass skipped: process access denied");
            return finish(found, 0, 0, DestroyStatus::AccessDenied, started);
        }
    }

    if found.findings.is_empty() {
        debug!(
            pid,
            denied_handles = found.denied_handles,
            "no mutex handle matched the patterns"
        );
        return finish(found, 0, 0, DestroyStatus::NotFound, started);
    }

    let attempted = found.findings.len();
    let mut destroyed = 0usize;
    for finding in &found.findings {
        match probe.close_handle(pid, finding.handle_value) {
            HandleAccess::Ok => {
                destroyed += 1;
                info!(
                    pid,
                    handle = finding.handle_value,
                    name = %finding.full_name,
                    "mutex handle closed"
                );
            }
            other => warn!(
                pid,
                handle = finding.handle_value,
                name = %finding.full_name,
                result = ?other,
                "mutex handle could not be closed"
            ),
        }
    }

    // Verification snapshot: the object is gone only if no matching handle is left. A second
    // handle on the same object (opened independently) would survive the first close, and this
    // is what catches it.
    let remaining = match scan_once(table, probe, pid, patterns) {
        Ok(outcome) => outcome,
        Err(status) => {
            warn!(
                pid,
                status, "verification snapshot failed after closing handles"
            );
            return finish(
                found,
                attempted,
                destroyed,
                DestroyStatus::Failed(status),
                started,
            );
        }
    };

    let status = match remaining.process_access {
        // The process died after we closed handles: the kernel closed the rest for us.
        ProcessAccess::Exited if destroyed > 0 => DestroyStatus::Destroyed,
        ProcessAccess::Exited => DestroyStatus::ProcessExited,
        // Not being able to look again is neither "still present" nor "destroyed".
        ProcessAccess::Denied(_) => DestroyStatus::Failed(access::STATUS_ACCESS_DENIED),
        ProcessAccess::Opened => {
            if remaining.findings.is_empty() {
                DestroyStatus::Destroyed
            } else {
                // A close that was refused leaves the handle in place, and a second handle on the
                // same object would survive the first close; both are "still present".
                DestroyStatus::StillPresent
            }
        }
    };

    info!(
        pid,
        attempted,
        destroyed,
        remaining = remaining.findings.len(),
        status = ?status,
        "destroy pass finished"
    );
    // `scan` reports the discovery pass, which is what the caller wants to log: the handles that
    // were found and destroyed. The verification pass only contributes to `status`, plus the
    // `denied_handles` count when it saw refusals the first pass did not.
    let mut reported = found;
    reported.denied_handles = reported.denied_handles.max(remaining.denied_handles);
    finish(reported, attempted, destroyed, status, started)
}

/// Attaches the counters and the elapsed time to the snapshot that will be reported.
fn finish(
    mut scan: ScanOutcome,
    attempted: usize,
    destroyed: usize,
    status: DestroyStatus,
    started: Instant,
) -> DestroyOutcome {
    scan.elapsed = started.elapsed();
    DestroyOutcome {
        attempted,
        destroyed,
        status,
        scan,
    }
}

/// Builds an outcome for a pass that produced no snapshot at all.
fn failed_outcome(
    status: DestroyStatus,
    process_access: ProcessAccess,
    elapsed: Duration,
    stalled: bool,
) -> DestroyOutcome {
    DestroyOutcome {
        attempted: 0,
        destroyed: 0,
        status,
        scan: ScanOutcome {
            findings: Vec::new(),
            process_access,
            denied_handles: 0,
            stalled,
            elapsed,
        },
    }
}

/// One snapshot of the table, reduced to the confirmed matches.
///
/// `Err` carries the `NTSTATUS` of a failed snapshot: that is the only failure that leaves the
/// pass without data, so it is the only one that is not modelled as a field of [`ScanOutcome`].
fn scan_once<T, P>(
    table: &mut T,
    probe: &mut P,
    pid: u32,
    patterns: &[String],
) -> Result<ScanOutcome, i32>
where
    T: HandleTable,
    P: HandleProbe,
{
    let started = Instant::now();
    let entries = table.snapshot()?;

    let mut outcome = ScanOutcome {
        findings: Vec::new(),
        process_access: ProcessAccess::Opened,
        denied_handles: 0,
        stalled: false,
        elapsed: Duration::ZERO,
    };

    outcome.process_access = probe.open_process(pid);
    if outcome.process_access != ProcessAccess::Opened {
        debug!(pid, access = ?outcome.process_access, "target process not opened");
        outcome.elapsed = started.elapsed();
        return Ok(outcome);
    }

    let needles: Vec<String> = patterns.iter().map(|p| p.to_lowercase()).collect();
    // Type indices are stable within one pass but not across boots, so the cache never leaves
    // this function (ADR 0003). Only successful resolutions are cached: a refusal belongs to one
    // handle, and the next handle with the same index may well be readable.
    let mut kinds: HashMap<u16, ObjectKind> = HashMap::new();
    let mut owned = 0usize;
    // A single handle reporting "process exited" is a race, not a fact about the process, so the
    // exit is only believed once every probe of this pass said so.
    let mut probes = 0usize;
    let mut exit_reports = 0usize;

    for entry in entries.iter().filter(|entry| entry.owner_pid == pid) {
        owned += 1;
        let kind = match kinds.get(&entry.type_index) {
            Some(kind) => *kind,
            None => {
                probes += 1;
                match probe.probe_type(pid, entry.handle_value) {
                    Ok(kind) => {
                        kinds.insert(entry.type_index, kind);
                        kind
                    }
                    Err(err) => {
                        note_probe_error(&mut outcome, &mut exit_reports, err);
                        debug!(
                            pid,
                            handle = entry.handle_value,
                            type_index = entry.type_index,
                            result = ?err,
                            "object type could not be resolved"
                        );
                        continue;
                    }
                }
            }
        };

        if kind != ObjectKind::Mutant {
            continue;
        }

        probes += 1;
        match probe.probe_name(pid, entry.handle_value) {
            Ok(name) => {
                // An empty pattern would match every mutant in the process, which is never the
                // intent; treating it as "no match" keeps a caller error from closing handles.
                let lowered = name.to_lowercase();
                let matched = needles
                    .iter()
                    .any(|needle| !needle.is_empty() && lowered.contains(needle));
                if !matched {
                    continue;
                }
                outcome.findings.push(MutantInfo {
                    owner_pid: pid,
                    handle_value: entry.handle_value,
                    full_name: name,
                    access: HandleAccess::Ok,
                });
            }
            Err(err) => {
                note_probe_error(&mut outcome, &mut exit_reports, err);
                debug!(
                    pid,
                    handle = entry.handle_value,
                    result = ?err,
                    "mutant name could not be read"
                );
            }
        }
    }

    // Every probe reported an exit and nothing matched: the process is gone, and "no mutex here"
    // would be the wrong answer.
    if probes > 0 && exit_reports == probes {
        debug!(pid, probes, "every handle probe reported an exited process");
        outcome.process_access = ProcessAccess::Exited;
    }

    debug!(
        pid,
        owned,
        matched = outcome.findings.len(),
        denied = outcome.denied_handles,
        "handle scan finished"
    );
    outcome.elapsed = started.elapsed();
    Ok(outcome)
}

/// Folds one failed probe into the scan counters.
fn note_probe_error(outcome: &mut ScanOutcome, exit_reports: &mut usize, err: HandleAccess) {
    match err {
        HandleAccess::Denied(_) => outcome.denied_handles += 1,
        HandleAccess::ProcessExited => *exit_reports += 1,
        HandleAccess::Ok
        | HandleAccess::InvalidHandle
        | HandleAccess::Unsupported
        | HandleAccess::Failed(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::object::table::HandleEntry;

    /// Handle table shared between the fake table and the fake probe.
    ///
    /// Closing a handle in a real process removes its table entry, so the verification snapshot
    /// only proves something if the fakes share that state.
    #[derive(Debug, Default)]
    struct FakeState {
        entries: Vec<HandleEntry>,
        closed: Vec<usize>,
        snapshot_calls: usize,
    }

    impl FakeState {
        fn live_entries(&self) -> Vec<HandleEntry> {
            self.entries
                .iter()
                .copied()
                .filter(|entry| !self.closed.contains(&entry.handle_value))
                .collect()
        }
    }

    /// Table whose snapshot is scripted, and which records how many times it was asked.
    struct FakeTable {
        state: Arc<Mutex<FakeState>>,
        fail_with: Option<i32>,
    }

    impl FakeTable {
        fn with_entries(entries: Vec<HandleEntry>) -> (Self, Arc<Mutex<FakeState>>) {
            let state = Arc::new(Mutex::new(FakeState {
                entries,
                ..FakeState::default()
            }));
            let table = Self {
                state: Arc::clone(&state),
                fail_with: None,
            };
            (table, state)
        }

        fn failing(status: i32) -> Self {
            Self {
                state: Arc::new(Mutex::new(FakeState::default())),
                fail_with: Some(status),
            }
        }
    }

    impl HandleTable for FakeTable {
        fn snapshot(&mut self) -> Result<Vec<HandleEntry>, i32> {
            if let Some(status) = self.fail_with {
                return Err(status);
            }
            let mut state = lock(&self.state);
            state.snapshot_calls += 1;
            Ok(state.live_entries())
        }
    }

    /// Probe whose answers are scripted per handle value.
    struct FakeProbe {
        state: Arc<Mutex<FakeState>>,
        process: ProcessAccess,
        /// Answers returned by `open_process` before [`Self::process`] takes over, so a test can
        /// script "opened, then the process was gone" across the two snapshots of one pass.
        process_script: Vec<ProcessAccess>,
        /// `handle_value -> type answer`.
        types: HashMap<usize, Result<ObjectKind, HandleAccess>>,
        /// `handle_value -> name answer`.
        names: HashMap<usize, Result<String, HandleAccess>>,
        /// Handles whose close is refused.
        close_refused: HashMap<usize, HandleAccess>,
        /// `probe_type` calls per handle, to prove the type cache works.
        type_calls: HashMap<usize, usize>,
    }

    impl FakeProbe {
        fn new(state: Arc<Mutex<FakeState>>) -> Self {
            Self {
                state,
                process: ProcessAccess::Opened,
                process_script: Vec::new(),
                types: HashMap::new(),
                names: HashMap::new(),
                close_refused: HashMap::new(),
                type_calls: HashMap::new(),
            }
        }

        fn with_process(mut self, access: ProcessAccess) -> Self {
            self.process = access;
            self
        }

        fn with_process_script(mut self, script: Vec<ProcessAccess>) -> Self {
            self.process_script = script;
            self
        }

        fn with_mutant(mut self, handle: usize, name: &str) -> Self {
            self.types.insert(handle, Ok(ObjectKind::Mutant));
            self.names.insert(handle, Ok(name.to_owned()));
            self
        }

        fn with_other(mut self, handle: usize) -> Self {
            self.types.insert(handle, Ok(ObjectKind::Other));
            self
        }

        fn with_type_error(mut self, handle: usize, err: HandleAccess) -> Self {
            self.types.insert(handle, Err(err));
            self
        }

        fn with_close_error(mut self, handle: usize, err: HandleAccess) -> Self {
            self.close_refused.insert(handle, err);
            self
        }

        fn closed(&self) -> Vec<usize> {
            lock(&self.state).closed.clone()
        }
    }

    impl HandleProbe for FakeProbe {
        fn open_process(&mut self, _pid: u32) -> ProcessAccess {
            if self.process_script.is_empty() {
                self.process
            } else {
                self.process_script.remove(0)
            }
        }

        fn probe_type(
            &mut self,
            _pid: u32,
            handle_value: usize,
        ) -> Result<ObjectKind, HandleAccess> {
            *self.type_calls.entry(handle_value).or_insert(0) += 1;
            self.types
                .get(&handle_value)
                .copied()
                .unwrap_or(Ok(ObjectKind::Unknown))
        }

        fn probe_name(&mut self, _pid: u32, handle_value: usize) -> Result<String, HandleAccess> {
            self.names
                .get(&handle_value)
                .cloned()
                .unwrap_or(Err(HandleAccess::InvalidHandle))
        }

        fn close_handle(&mut self, _pid: u32, handle_value: usize) -> HandleAccess {
            if let Some(err) = self.close_refused.get(&handle_value) {
                return *err;
            }
            lock(&self.state).closed.push(handle_value);
            HandleAccess::Ok
        }
    }

    fn lock(state: &Arc<Mutex<FakeState>>) -> std::sync::MutexGuard<'_, FakeState> {
        // A panicking test poisons the state; the data is still readable and the assertion that
        // follows is more useful than a second panic about poisoning.
        state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn entry(pid: u32, handle: usize, type_index: u16) -> HandleEntry {
        HandleEntry {
            owner_pid: pid,
            handle_value: handle,
            type_index,
            // `MUTANT_ALL_ACCESS`; the pass does not depend on it, it is only logged.
            granted_access: 0x001f_0001,
        }
    }

    /// Three mutants (two of them owned by another process) plus ten non-mutants.
    fn mixed(target: u32) -> (FakeTable, FakeProbe) {
        let mut entries = vec![
            entry(target, 0x10, 1),
            entry(target + 1, 0x20, 1),
            entry(target + 1, 0x21, 1),
        ];
        for handle in 0x30..0x3a {
            entries.push(entry(target, handle, 2));
        }
        let (table, state) = FakeTable::with_entries(entries);

        let mut probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\Sessions\1\BaseNamedObjects\wgc_game_mtx_test")
            .with_mutant(0x20, r"\Sessions\1\BaseNamedObjects\wgc_game_mtx_other")
            .with_mutant(0x21, r"\Sessions\1\BaseNamedObjects\wgc_game_mtx_other2");
        for handle in 0x30..0x3a {
            probe = probe.with_other(handle);
        }
        (table, probe)
    }

    #[test]
    fn exactly_one_finding_among_three_mutants_and_ten_other_handles() {
        let target = 1234;
        let (mut table, mut probe) = mixed(target);

        let outcome = scan_once(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        )
        .expect("snapshot");

        assert_eq!(
            outcome.findings.len(),
            1,
            "findings: {:?}",
            outcome.findings
        );
        assert_eq!(outcome.findings[0].owner_pid, target);
        assert_eq!(outcome.findings[0].handle_value, 0x10);
        assert_eq!(outcome.findings[0].access, HandleAccess::Ok);
        assert_eq!(outcome.process_access, ProcessAccess::Opened);
        assert_eq!(outcome.denied_handles, 0);
        assert!(!outcome.stalled);
    }

    #[test]
    fn one_pass_matches_several_patterns() {
        // The client guards its lock with more than one mutex, so both fragments must match in
        // the same pass — a second pass would pay for another table snapshot for nothing.
        let (mut table, state) = FakeTable::with_entries(vec![
            entry(9, 0x10, 1),
            entry(9, 0x11, 1),
            entry(9, 0x12, 1),
        ]);
        let mut probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a")
            .with_mutant(0x11, r"\BaseNamedObjects\wgc_running_games_mtx_b")
            .with_mutant(0x12, r"\BaseNamedObjects\unrelated_mtx_c");

        let patterns = [
            "wgc_game_mtx".to_string(),
            "wgc_running_games_mtx".to_string(),
        ];
        let outcome = scan_once(&mut table, &mut probe, 9, &patterns).expect("snapshot");

        let mut handles: Vec<usize> = outcome.findings.iter().map(|f| f.handle_value).collect();
        handles.sort_unstable();
        assert_eq!(
            handles,
            vec![0x10, 0x11],
            "both fragments matched, the unrelated mutex did not"
        );
    }

    #[test]
    fn an_empty_pattern_never_matches() {
        // A blank fragment would otherwise match every mutant in the process and close handles
        // the caller never asked about.
        let (table, state) = FakeTable::with_entries(vec![entry(5, 0x10, 1)]);
        let mut probe = FakeProbe::new(state).with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx");
        let mut table = table;

        let outcome = scan_once(&mut table, &mut probe, 5, &[String::new()]).expect("snapshot");
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn name_matching_is_case_insensitive_and_substring() {
        let (mut table, mut probe) = {
            let (table, state) = FakeTable::with_entries(vec![entry(7, 0x10, 1)]);
            let probe = FakeProbe::new(state)
                .with_mutant(0x10, r"\Sessions\1\BaseNamedObjects\WGC_GAME_MTX_abc");
            (table, probe)
        };
        let outcome =
            scan_once(&mut table, &mut probe, 7, &["wgc_game_mtx".to_string()]).expect("snapshot");
        assert_eq!(outcome.findings.len(), 1, "matching ignores case");

        let (mut table, mut probe) = {
            let (table, state) = FakeTable::with_entries(vec![entry(7, 0x10, 1)]);
            let probe =
                FakeProbe::new(state).with_mutant(0x10, r"\BaseNamedObjects\lgc_game_mtx_abc");
            (table, probe)
        };
        let outcome =
            scan_once(&mut table, &mut probe, 7, &["wgc_game_mtx".to_string()]).expect("snapshot");
        assert!(
            outcome.findings.is_empty(),
            "a different game's mutex must not match"
        );
    }

    #[test]
    fn denied_and_exited_handles_do_not_stop_the_pass() {
        let target = 555;
        let mut entries = Vec::new();
        for handle in 0x10..0x14 {
            entries.push(entry(target, handle, 1));
        }
        entries.push(entry(target, 0x20, 2));
        entries.push(entry(target, 0x30, 3));
        let (mut table, state) = FakeTable::with_entries(entries);

        let mut probe =
            FakeProbe::new(state).with_mutant(0x30, r"\BaseNamedObjects\wgc_game_mtx_live");
        for handle in 0x10..0x14 {
            probe =
                probe.with_type_error(handle, HandleAccess::Denied(access::ERROR_ACCESS_DENIED));
        }
        probe = probe.with_type_error(0x20, HandleAccess::ProcessExited);

        let outcome = scan_once(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        )
        .expect("snapshot");

        assert_eq!(outcome.denied_handles, 4, "four refusals must be counted");
        assert_eq!(
            outcome.findings.len(),
            1,
            "the readable mutant must be found"
        );
        assert_eq!(outcome.findings[0].handle_value, 0x30);
        assert!(!outcome.stalled);
    }

    #[test]
    fn one_type_index_is_resolved_once_per_pass() {
        let target = 900;
        let (mut table, state) = FakeTable::with_entries(vec![
            entry(target, 0x10, 4),
            entry(target, 0x11, 4),
            entry(target, 0x12, 4),
        ]);
        let mut probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a")
            .with_mutant(0x11, r"\BaseNamedObjects\wgc_game_mtx_b")
            .with_mutant(0x12, r"\BaseNamedObjects\wgc_game_mtx_c");

        let outcome = scan_once(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        )
        .expect("snapshot");

        assert_eq!(outcome.findings.len(), 3);
        assert_eq!(
            probe.type_calls.values().sum::<usize>(),
            1,
            "one probe per distinct type index, not per handle"
        );
    }

    #[test]
    fn a_process_that_exits_mid_pass_is_not_reported_as_no_mutex() {
        let target = 321;
        let (mut table, state) = FakeTable::with_entries(vec![
            entry(target, 0x10, 1),
            entry(target, 0x11, 2),
            entry(target, 0x12, 3),
        ]);
        let mut probe = FakeProbe::new(state)
            .with_type_error(0x10, HandleAccess::ProcessExited)
            .with_type_error(0x11, HandleAccess::ProcessExited)
            .with_type_error(0x12, HandleAccess::ProcessExited);

        let outcome = scan_once(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        )
        .expect("snapshot");

        assert_eq!(
            outcome.process_access,
            ProcessAccess::Exited,
            "every probe reported an exit, so `ProcessExited` is the only honest answer"
        );
        assert!(outcome.findings.is_empty());
        assert_eq!(
            outcome.denied_handles, 0,
            "an exit is a race, not a refusal"
        );
    }

    #[test]
    fn a_single_exit_report_is_not_enough_to_declare_the_process_gone() {
        // A handle can go stale on its own; only a unanimous answer means the process exited.
        let target = 322;
        let (mut table, state) =
            FakeTable::with_entries(vec![entry(target, 0x10, 1), entry(target, 0x11, 2)]);
        let mut probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a")
            .with_type_error(0x11, HandleAccess::ProcessExited);

        let outcome = scan_once(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        )
        .expect("snapshot");

        assert_eq!(outcome.process_access, ProcessAccess::Opened);
        assert_eq!(
            outcome.findings.len(),
            1,
            "the readable mutant must survive"
        );
    }

    #[test]
    fn a_failed_snapshot_is_reported_as_a_status() {
        let mut table = FakeTable::failing(access::STATUS_ACCESS_DENIED);
        let mut probe = FakeProbe::new(Arc::new(Mutex::new(FakeState::default())));

        let outcome = run_pass(&mut table, &mut probe, 42, &["wgc_game_mtx".to_string()]);

        assert_eq!(
            outcome.status,
            DestroyStatus::Failed(access::STATUS_ACCESS_DENIED)
        );
        assert_eq!(outcome.attempted, 0);
        assert_eq!(outcome.destroyed, 0);
    }

    #[test]
    fn a_denied_process_yields_access_denied_without_any_close() {
        let (mut table, probe) = mixed(1234);
        let mut probe = probe.with_process(ProcessAccess::Denied(access::ERROR_ACCESS_DENIED));

        let outcome = run_pass(&mut table, &mut probe, 1234, &["wgc_game_mtx".to_string()]);

        assert_eq!(outcome.status, DestroyStatus::AccessDenied);
        assert_eq!(outcome.attempted, 0);
        assert!(probe.closed().is_empty());
    }

    #[test]
    fn an_exited_process_is_reported_as_such() {
        let (mut table, probe) = mixed(1234);
        let mut probe = probe.with_process(ProcessAccess::Exited);

        let outcome = run_pass(&mut table, &mut probe, 1234, &["wgc_game_mtx".to_string()]);
        assert_eq!(outcome.status, DestroyStatus::ProcessExited);
    }

    #[test]
    fn an_unmatched_pattern_reports_not_found() {
        let (mut table, mut probe) = mixed(1234);

        let outcome = run_pass(&mut table, &mut probe, 1234, &["lgc_game_mtx".to_string()]);

        assert_eq!(outcome.status, DestroyStatus::NotFound);
        assert_eq!(outcome.attempted, 0);
        assert!(probe.closed().is_empty());
    }

    #[test]
    fn a_matched_handle_is_closed_and_verified() {
        let target = 1234;
        let (mut table, mut probe) = mixed(target);
        let state = Arc::clone(&table.state);

        let outcome = run_pass(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        );

        assert_eq!(outcome.attempted, 1);
        assert_eq!(outcome.destroyed, 1);
        assert_eq!(outcome.status, DestroyStatus::Destroyed);
        assert_eq!(probe.closed(), vec![0x10]);
        assert_eq!(
            outcome.scan.findings.len(),
            1,
            "the discovery snapshot must report the handle that was destroyed"
        );
        assert_eq!(
            lock(&state).snapshot_calls,
            2,
            "a pass takes one snapshot plus one verification snapshot"
        );
    }

    #[test]
    fn a_refused_close_leaves_the_handle_present() {
        let target = 1234;
        let (mut table, mut probe) = mixed(target);
        probe
            .close_refused
            .insert(0x10, HandleAccess::Denied(access::ERROR_ACCESS_DENIED));

        let outcome = run_pass(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        );

        assert_eq!(outcome.attempted, 1);
        assert_eq!(outcome.destroyed, 0);
        assert_eq!(
            outcome.status,
            DestroyStatus::StillPresent,
            "the handle could not be closed, so the mutex is still there"
        );
        assert_eq!(
            outcome.scan.findings.len(),
            1,
            "the unclosed handle must be reported"
        );
    }

    #[test]
    fn a_partially_destroyed_set_is_still_present() {
        let target = 1234;
        let (mut table, state) =
            FakeTable::with_entries(vec![entry(target, 0x10, 1), entry(target, 0x11, 1)]);
        let mut probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a")
            .with_mutant(0x11, r"\BaseNamedObjects\wgc_game_mtx_b")
            .with_close_error(0x11, HandleAccess::Denied(access::ERROR_ACCESS_DENIED));

        let outcome = run_pass(
            &mut table,
            &mut probe,
            target,
            &["wgc_game_mtx".to_string()],
        );

        assert_eq!(outcome.attempted, 2);
        assert_eq!(outcome.destroyed, 1);
        assert_eq!(outcome.status, DestroyStatus::StillPresent);
    }

    #[test]
    fn a_process_that_dies_after_the_closes_counts_as_destroyed() {
        let target = 1234;
        let (table, state) = FakeTable::with_entries(vec![entry(target, 0x10, 1)]);
        let probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a")
            // Opened for the first snapshot, gone for the verification one.
            .with_process_script(vec![ProcessAccess::Opened, ProcessAccess::Exited]);

        let outcome = destroy_with(
            table,
            probe,
            target,
            &["wgc_game_mtx"],
            Duration::from_secs(30),
        );

        assert_eq!(outcome.attempted, 1);
        assert_eq!(outcome.destroyed, 1);
        assert_eq!(
            outcome.status,
            DestroyStatus::Destroyed,
            "the kernel closed the remaining handles when the process died"
        );
    }

    #[test]
    fn a_verification_snapshot_that_cannot_open_the_process_is_not_destroyed() {
        let target = 1234;
        let (table, state) = FakeTable::with_entries(vec![entry(target, 0x10, 1)]);
        let probe = FakeProbe::new(state)
            .with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a")
            .with_process_script(vec![
                ProcessAccess::Opened,
                ProcessAccess::Denied(access::ERROR_ACCESS_DENIED),
            ]);

        let outcome = destroy_with(
            table,
            probe,
            target,
            &["wgc_game_mtx"],
            Duration::from_secs(30),
        );

        assert_eq!(
            outcome.status,
            DestroyStatus::Failed(access::STATUS_ACCESS_DENIED),
            "not being able to look again must not be reported as success"
        );
    }

    /// Table that blocks forever inside `snapshot`, to exercise the watchdog.
    struct BlockingTable;

    impl HandleTable for BlockingTable {
        fn snapshot(&mut self) -> Result<Vec<HandleEntry>, i32> {
            loop {
                std::thread::park();
            }
        }
    }

    #[test]
    fn a_stalled_pass_is_abandoned_within_its_budget() {
        let budget = Duration::from_millis(120);
        let started = Instant::now();

        let outcome = destroy_with(
            BlockingTable,
            FakeProbe::new(Arc::new(Mutex::new(FakeState::default()))),
            4242,
            &["wgc_game_mtx"],
            budget,
        );

        let elapsed = started.elapsed();
        assert!(outcome.scan.stalled, "a hung worker must be reported");
        assert_eq!(
            outcome.status,
            DestroyStatus::Failed(access::STATUS_TIMEOUT)
        );
        assert_eq!(
            outcome.scan.process_access,
            ProcessAccess::Denied(access::ERROR_TIMEOUT)
        );
        assert_eq!(outcome.attempted, 0);
        assert!(
            elapsed >= budget,
            "the watchdog must wait out the budget, got {elapsed:?}"
        );
        assert!(
            elapsed < budget + Duration::from_secs(5),
            "the watchdog must not wait much longer than the budget, got {elapsed:?}"
        );
    }

    #[test]
    fn a_pass_through_the_watchdog_returns_its_result() {
        let (table, state) = FakeTable::with_entries(vec![entry(77, 0x10, 1)]);
        let probe = FakeProbe::new(state).with_mutant(0x10, r"\BaseNamedObjects\wgc_game_mtx_a");

        let outcome = destroy_with(table, probe, 77, &["wgc_game_mtx"], Duration::from_secs(30));

        assert!(!outcome.scan.stalled);
        assert_eq!(outcome.status, DestroyStatus::Destroyed);
        assert_eq!(outcome.destroyed, 1);
    }

    /// Host build: the real platform seams must refuse without panicking, and the refusal has to
    /// be visible in the result rather than look like "no mutex here".
    ///
    /// Host-only: under Wine and on Windows the same entry point is backed by the real Native
    /// API and would scan the test process itself.
    #[cfg(not(windows))]
    #[test]
    fn the_platform_seams_refuse_on_a_host_build() {
        let outcome = destroy_mutex_for(
            std::process::id(),
            &["wgc_game_mtx"],
            Duration::from_secs(30),
        );

        assert!(!outcome.scan.stalled, "a refusal is not a stall");
        assert_eq!(outcome.attempted, 0);
        assert_eq!(
            outcome.status,
            DestroyStatus::Failed(access::STATUS_NOT_IMPLEMENTED)
        );
        assert!(outcome.scan.findings.is_empty());
    }
}
