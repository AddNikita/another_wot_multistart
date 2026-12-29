//! Entry point: watch the process list and destroy the single-instance mutex of every game
//! client that appears.
//!
//! Two run modes (ADR 0007), both from one artifact:
//!
//! * no flags — background: the binary is a `windows`-subsystem program, so no console exists
//!   and the subscriber is never installed. Nothing is printed, and a `tracing` macro is a
//!   no-op because there is no writer;
//! * `--debug` — attach the parent console (or allocate one), reopen the standard handles on
//!   `CONOUT$`/`CONIN$`, enable ANSI colours and log.
//!
//! Logging is deliberately sparse (plan §12): a tick that changes nothing writes nothing, and
//! one persistent condition per instance is reported once instead of once per retry.

#![windows_subsystem = "windows"]

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use tracing::{debug, error, info, warn};

use another_wot_multistart::config::{
    GameConfig, POLL_INTERVAL_ACTIVE, POLL_INTERVAL_IDLE, match_game,
};
use another_wot_multistart::error::MonitorError;
use another_wot_multistart::identity::ProcessIdentity;
use another_wot_multistart::logger;
use another_wot_multistart::object::{DestroyOutcome, DestroyStatus, destroy_mutex_for};
use another_wot_multistart::process::monitor::{PollingProcessSource, query_identity};
use another_wot_multistart::process::{ProcessEvent, ProcessEventSource, ProcessSnapshot};

/// Upper bound on simultaneously waiting tasks.
///
/// Two clients are expected; eight leaves room for a restart whose previous task is still
/// finishing. The bound is not a tuning knob — it only keeps an unexpected burst of detected
/// instances from creating an unbounded number of threads.
const MAX_ACTIVE_TASKS: usize = 100;

/// Budget for one destroy pass, including its verification snapshot.
///
/// The pass is one handle-table snapshot plus a few `NtQueryObject` calls; the whole path from
/// "game started" to "scan done" was measured at well under a second (§7 of the plan). Two
/// seconds is far above the expected cost, yet short enough that the watchdog (ADR 0005) hands
/// control back quickly if a `NtQueryObject` never returns.
const DESTROY_BUDGET: Duration = Duration::from_millis(2000);

/// Wait between two destroy passes for the same instance.
///
/// One pass is not enough: the game may create its mutex after the configured delay, and it may
/// re-create it later (the object is destroyed as soon as its last handle closes). Five seconds
/// keeps the lock from surviving long after the client finishes loading, which is the case that
/// matters in practice: the client takes longer than the configured delay to create its mutex,
/// so the first pass misses it. Each retry costs a handle-table snapshot — the expensive
/// operation of the whole program — but that cost is a fraction of a millisecond, and it is
/// only paid for instances that are actually running.
const DESTROY_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Key used by [`ReportedStates`] for conditions that are not about one process.
///
/// PID 0 is the Windows "System Idle Process" and never matches a tracked game, so it cannot
/// collide with a real instance.
const NO_PROCESS: u32 = 0;

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let command = match parse_args(&args) {
        Ok(command) => command,
        Err(message) => {
            // The console is requested here as well: an error message nobody can see is not an
            // error message. `--help`/`--version` behave the same way for the same reason.
            let _console = attach_console();
            emit(&format!(
                "another_wot_multistart: {message}\nTry --help for usage.\n"
            ));
            std::process::exit(2);
        }
    };

    match command {
        Command::Help => {
            let _console = attach_console();
            emit(USAGE);
        }
        Command::Version => {
            let _console = attach_console();
            emit(concat!(
                env!("CARGO_PKG_NAME"),
                " ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            ));
        }
        Command::Run { debug } => run(debug),
    }
}

/// What the command line asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Command {
    /// Start monitoring. `debug` selects the console-logging mode.
    Run { debug: bool },
    /// Print usage and exit successfully.
    Help,
    /// Print the version and exit successfully.
    Version,
}

/// Short usage text; `--help` and the "unknown argument" path both end here.
///
/// Pure ASCII on purpose: this text goes to whatever console the user has, and a non-ASCII
/// character would render as mojibake under a code page that is not UTF-8.
const USAGE: &str = "\
another_wot_multistart - lifts the second-client lock of World of Tanks / Tanki

Usage: another_wot_multistart [--debug]

  (no flags)    run in the background: no console window, no output
  --debug       attach a console and log what is detected and destroyed
  -h, --help    print this help
  -V, --version print the version
";

/// Parses the arguments after the program name.
///
/// `--help` and `--version` win over `--debug`: they are informational and must never start the
/// monitor. Any unknown argument is an error rather than being ignored, so a typo cannot
/// silently start a background process that does nothing visible.
fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let mut debug = false;
    let mut help = false;
    let mut version = false;

    for arg in args {
        match arg.to_str() {
            Some("--debug") => debug = true,
            Some("-h" | "--help") => help = true,
            Some("-V" | "--version") => version = true,
            Some(other) => return Err(format!("unknown argument: {other}")),
            // A flag is ASCII, so non-UTF-8 input is never a flag we know.
            None => {
                return Err(format!(
                    "argument is not valid UTF-8: {}",
                    arg.to_string_lossy()
                ));
            }
        }
    }

    Ok(if help {
        Command::Help
    } else if version {
        Command::Version
    } else {
        Command::Run { debug }
    })
}

/// Runs the monitor. Returns only if the process is asked to stop, which never happens.
fn run(debug: bool) {
    // The console must be in place before the first write to standard output: Rust caches the
    // standard handles on first use, and a `windows`-subsystem process starts with invalid ones.
    let console = if debug { Some(attach_console()) } else { None };
    // Colours are enabled only if the console really accepted VT processing. Anything else —
    // a redirected stream, an old host, a failed `SetConsoleMode` — degrades to plain text.
    let colors = console.as_ref().is_some_and(|console| console.ansi);
    if debug && let Err(err) = logger::init(colors) {
        emit(&format!(
            "another_wot_multistart: logger initialisation failed: {err}\n"
        ));
    }
    // The guard keeps the reopened `CONOUT$`/`CONIN$` handles open for the process lifetime;
    // dropping it would leave the standard handles dangling.
    let _console = console;

    let mut source = PollingProcessSource::new();
    let active: Arc<Mutex<HashSet<ProcessIdentity>>> = Arc::new(Mutex::new(HashSet::new()));
    // Only the poll failure is recorded here: everything about an individual instance is
    // reported by that instance's own task, which owns the state it talks about.
    let mut reported = ReportedStates::default();

    info!("monitor started");

    match source.initial() {
        Ok(existing) => {
            for snapshot in &existing {
                info!(
                    pid = snapshot.identity.pid,
                    name = %snapshot.image_name.to_string_lossy(),
                    "existing process detected"
                );
                schedule_delayed_scan(snapshot, &active);
            }
        }
        Err(err) => {
            error!(error = %err, "initial process enumeration failed; continuing with polling")
        }
    }

    loop {
        match source.next() {
            Ok(events) => {
                // The snapshot worked, so a previous failure is over and may be reported again.
                reported.forget(NO_PROCESS);
                for event in events {
                    match event {
                        ProcessEvent::Started(snapshot) => {
                            info!(
                                pid = snapshot.identity.pid,
                                name = %snapshot.image_name.to_string_lossy(),
                                "new process detected"
                            );
                            schedule_delayed_scan(&snapshot, &active);
                        }
                        ProcessEvent::Exited(identity) => {
                            debug!(pid = identity.pid, "process exited");
                        }
                    }
                }
            }
            Err(err) => {
                // A snapshot failure repeats on every tick; the first one is the news.
                if reported.observe(NO_PROCESS, LogKind::PollFailed) {
                    warn!(error = %err, "process poll failed");
                }
            }
        }

        let interval = if source.tracked() > 0 {
            POLL_INTERVAL_ACTIVE
        } else {
            POLL_INTERVAL_IDLE
        };
        thread::sleep(interval);
    }
}

/// Starts the delayed processing for `snapshot`, unless a task for the same instance is queued.
fn schedule_delayed_scan(
    snapshot: &ProcessSnapshot,
    active: &Arc<Mutex<HashSet<ProcessIdentity>>>,
) {
    let Some(game) = match_game(&snapshot.image_name) else {
        warn!(
            pid = snapshot.identity.pid,
            name = %snapshot.image_name.to_string_lossy(),
            "no game configuration for the detected image; not scheduling"
        );
        return;
    };

    let identity = snapshot.identity;
    {
        let mut queued = lock_active(active);
        if !queued.insert(identity) {
            debug!(
                pid = identity.pid,
                "task already scheduled for this instance"
            );
            return;
        }
        if queued.len() > MAX_ACTIVE_TASKS {
            queued.remove(&identity);
            warn!(
                pid = identity.pid,
                limit = MAX_ACTIVE_TASKS,
                "too many active tasks; dropping this one"
            );
            return;
        }
    }

    info!(
        pid = identity.pid,
        delay_ms = game.delay.as_millis() as u64,
        "task scheduled"
    );

    let guard = ActiveGuard {
        identity,
        active: Arc::clone(active),
    };
    let spawned = thread::Builder::new()
        .name(format!("scan-{}", identity.pid))
        .spawn(move || {
            // The guard is dropped (and the instance released) even if the task unwinds, so a
            // panicking pass cannot block every later task for the same instance.
            let _guard = guard;
            run_delayed_scan(identity, game);
        });

    if let Err(err) = spawned {
        warn!(pid = identity.pid, error = %err, "task thread could not be started");
        lock_active(active).remove(&identity);
    }
}

/// Releases one instance from the `active` set when its task ends, including on unwind.
struct ActiveGuard {
    identity: ProcessIdentity,
    active: Arc<Mutex<HashSet<ProcessIdentity>>>,
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        lock_active(&self.active).remove(&self.identity);
    }
}

/// Waits for the configured delay, then destroys the game mutex of that instance.
///
/// Repeats with [`DESTROY_RETRY_INTERVAL`] until the instance is gone or its `start` time
/// changed, because the game may create — or re-create — its mutex at any point while it runs.
/// Neither the sleep nor the pass holds the `active` lock.
fn run_delayed_scan(identity: ProcessIdentity, game: &'static GameConfig) {
    thread::sleep(game.delay);

    // Two recorders on purpose. "The pass found and did X" and "the instance could not be
    // re-read" are independent conditions: sharing one recorder would make them overwrite each
    // other and turn two rare records into one record every retry.
    let mut passes = ReportedStates::default();
    let mut checks = ReportedStates::default();
    let mut first_pass = true;

    loop {
        if !first_pass {
            // Sleep first, then re-check: the instance may have exited, or its pid may now
            // belong to another instance, while we were waiting.
            thread::sleep(DESTROY_RETRY_INTERVAL);
        }
        first_pass = false;

        match check_instance(identity) {
            InstanceCheck::Same => {
                // The identity is readable again, so a future failure is news once more.
                checks.forget(identity.pid);
            }
            InstanceCheck::Gone => {
                // Expected race (game closed, or restarted with a new identity), not a fault.
                debug!(
                    pid = identity.pid,
                    "task finished: instance exited or was replaced"
                );
                return;
            }
            InstanceCheck::Unknown(err) => {
                if checks.observe(identity.pid, LogKind::IdentityUnavailable) {
                    warn!(
                        pid = identity.pid,
                        error = %err,
                        "instance could not be re-checked; running the pass anyway"
                    );
                }
            }
        }

        let outcome = destroy_mutex_for(identity.pid, game.mutant_patterns, DESTROY_BUDGET);
        // A pass that ended because the process exited has nothing left to retry.
        let exited = outcome.status == DestroyStatus::ProcessExited;
        report_destroy(identity, game, &outcome, &mut passes);
        if exited {
            return;
        }
    }
}

/// Result of re-reading the identity of the instance a task was scheduled for.
enum InstanceCheck {
    /// Same pid and same creation time: the instance we were scheduled for is still running.
    Same,
    /// The process is gone, or the pid now belongs to a different instance.
    Gone,
    /// The identity could not be read at all. This proves nothing about the instance.
    Unknown(MonitorError),
}

/// Reports whether `identity` still names the running process instance.
fn check_instance(identity: ProcessIdentity) -> InstanceCheck {
    match query_identity(identity.pid) {
        Ok(current) if current == identity => InstanceCheck::Same,
        Ok(_) => InstanceCheck::Gone,
        // Vanishing between the delay and this check is the race the delay invites.
        Err(err) if err.is_process_gone() => InstanceCheck::Gone,
        Err(err) => InstanceCheck::Unknown(err),
    }
}

/// Logs one destroy outcome, at most once per state per instance.
fn report_destroy(
    identity: ProcessIdentity,
    game: &GameConfig,
    outcome: &DestroyOutcome,
    reported: &mut ReportedStates,
) {
    let pid = identity.pid;
    let found = outcome.scan.findings.len();
    let matched = matched_patterns(game, outcome);

    if reported.observe_presence(pid, found > 0) && found > 0 {
        info!(pid, name = %matched, count = found, "mutex found");
    }

    let kind = LogKind::of(&outcome.status);
    if !reported.observe(pid, kind) {
        // The same conclusion as the previous pass: the record already exists, and repeating it
        // every thirty seconds would bury the change that actually matters.
        return;
    }

    match outcome.status {
        // Destroying the lock is the point of the program, so success is INFO, not WARN.
        DestroyStatus::Destroyed => info!(
            pid,
            name = %matched,
            handles_closed = outcome.destroyed,
            attempted = outcome.attempted,
            "mutex destroyed"
        ),
        DestroyStatus::NotFound => debug!(
            pid,
            name = %configured_patterns(game),
            denied_handles = outcome.scan.denied_handles,
            "mutex not found"
        ),
        DestroyStatus::StillPresent => warn!(
            pid,
            name = %matched,
            remaining = found,
            "mutex still present after close"
        ),
        DestroyStatus::AccessDenied => warn!(
            pid,
            name = %configured_patterns(game),
            "mutex destroy denied: process could not be opened for handle duplication"
        ),
        DestroyStatus::ProcessExited => warn!(
            pid,
            name = %configured_patterns(game),
            "mutex destroy skipped: process exited"
        ),
        DestroyStatus::Failed(code) => error!(
            pid,
            name = %configured_patterns(game),
            code,
            stalled = outcome.scan.stalled,
            elapsed_ms = outcome.scan.elapsed.as_millis() as u64,
            "mutex destroy failed"
        ),
    }
}

/// The fragments this client is configured to match, for messages about a pass that found none.
fn configured_patterns(game: &GameConfig) -> String {
    game.mutant_patterns.join(",")
}

/// The fragments that actually matched in this pass, for messages about a pass that found some.
///
/// The object's full name is far longer than the fragment that identifies it
/// (`\Sessions\1\BaseNamedObjects\...`), so the log names the fragment and not the whole path.
fn matched_patterns(game: &GameConfig, outcome: &DestroyOutcome) -> String {
    let mut matched: Vec<&str> = Vec::new();
    for finding in &outcome.scan.findings {
        let lowered = finding.full_name.to_lowercase();
        for pattern in game.mutant_patterns {
            if lowered.contains(&pattern.to_lowercase()) && !matched.contains(pattern) {
                matched.push(pattern);
            }
        }
    }
    matched.join(",")
}

/// Condition of a process or of the monitor whose repetition must not be logged again.
///
/// The payload of [`DestroyStatus::Failed`] is deliberately absent: a retry that fails again with
/// a different code is the same non-progress, and repeating it every thirty seconds is exactly
/// the per-tick spam the plan forbids.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LogKind {
    Destroyed,
    NotFound,
    StillPresent,
    AccessDenied,
    ProcessExited,
    Failed,
    /// The instance of a scheduled task could not be re-read.
    IdentityUnavailable,
    /// The process list could not be snapshotted.
    PollFailed,
}

impl LogKind {
    fn of(status: &DestroyStatus) -> Self {
        match status {
            DestroyStatus::Destroyed => Self::Destroyed,
            DestroyStatus::NotFound => Self::NotFound,
            DestroyStatus::StillPresent => Self::StillPresent,
            DestroyStatus::AccessDenied => Self::AccessDenied,
            DestroyStatus::ProcessExited => Self::ProcessExited,
            DestroyStatus::Failed(_) => Self::Failed,
        }
    }
}

/// Which condition of a process has already been logged.
///
/// Two different questions are asked about one instance: *is its mutex there* (a level, which
/// changes only twice per mutex lifetime) and *what did the last pass conclude* (an event per
/// pass). Keeping them apart is what makes "report changes, not ticks" correct: a persistent
/// `StillPresent` repeats the same level and the same conclusion, so it produces exactly one
/// record, while a mutex the game re-creates goes absent → present and is reported again.
///
/// A recorder tracks exactly one source of conditions. Pass conclusions and identity-check
/// failures use separate recorders, because they alternate: a permanently unreadable identity
/// would otherwise be "different from the last condition" on every retry and be logged forever.
#[derive(Debug, Default)]
struct ReportedStates {
    /// Per process: whether a mutex was present, and the last kind that was logged.
    seen: HashMap<u32, Reported>,
}

#[derive(Debug, Default)]
struct Reported {
    /// `None` until the first observation; then whether a matching mutex was there.
    mutex_present: Option<bool>,
    /// The last condition logged for this process.
    last: Option<LogKind>,
}

impl ReportedStates {
    /// Reports whether the mutex presence of `pid` is a change worth logging.
    ///
    /// A mutex that appears clears [`Reported::last`], so the conclusion of the pass that found
    /// it is news even if it coincides with the previous conclusion: destroying a re-created
    /// mutex must be visible, not suppressed as "the same state as before".
    fn observe_presence(&mut self, pid: u32, present: bool) -> bool {
        let reported = self.seen.entry(pid).or_default();
        if reported.mutex_present == Some(present) {
            return false;
        }
        reported.mutex_present = Some(present);
        if present {
            reported.last = None;
        }
        true
    }

    /// Records that `pid` is in `kind` and reports whether that differs from what was logged.
    fn observe(&mut self, pid: u32, kind: LogKind) -> bool {
        let reported = self.seen.entry(pid).or_default();
        if reported.last == Some(kind) {
            return false;
        }
        reported.last = Some(kind);
        true
    }

    /// Forgets the recorded state of `pid`, so the next observation counts as a change.
    fn forget(&mut self, pid: u32) {
        self.seen.remove(&pid);
    }
}

fn lock_active(
    active: &Arc<Mutex<HashSet<ProcessIdentity>>>,
) -> MutexGuard<'_, HashSet<ProcessIdentity>> {
    // A panic in another task thread would poison the set; the data itself stays usable.
    active
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Writes `text` to standard output, ignoring failures.
///
/// `println!` panics when the write fails, and a run without a console legitimately has nowhere
/// to write; a diagnostic message must never be the reason the process dies.
fn emit(text: &str) {
    use std::io::Write;

    let mut stdout = std::io::stdout();
    let _ = stdout.write_all(text.as_bytes());
    let _ = stdout.flush();
}

/// A console attached for this process.
///
/// The reopened device files are owned by this value on purpose: `SetStdHandle` only stores the
/// handle value, so dropping the file would leave the standard handles pointing at nothing.
struct Console {
    /// Whether the console accepted `ENABLE_VIRTUAL_TERMINAL_PROCESSING`.
    ansi: bool,
    /// Reopened `CONOUT$`/`CONIN$`, kept open for the process lifetime.
    #[cfg(windows)]
    _devices: Vec<std::fs::File>,
}

/// Attaches a console to this `windows`-subsystem process and prepares it for logging.
///
/// Order matters: the console is attached first, then the standard handles are repointed (they
/// are invalid until then, per the `AttachConsole` documentation), then ANSI support is
/// requested on the resulting output handle.
#[cfg(windows)]
fn attach_console() -> Console {
    use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole};

    // A standard output the caller already supplied is used as is and no console is requested.
    // That is the `another_wot_multistart --debug > log.txt` case: the redirected stream is what the
    // user asked for, while attaching to the parent console would replace the handle and send
    // the records to the console instead of the file. A `windows`-subsystem process normally
    // starts with an invalid handle, so this branch only triggers on a real hand-off.
    if has_supplied_output() {
        return Console {
            ansi: enable_virtual_terminal(),
            _devices: Vec::new(),
        };
    }

    // First choice: the console the user started us from (`cmd`, PowerShell, Windows
    // Terminal). Fallback: no parent console — launched by double-click or from a shortcut —
    // so create our own window. A failure of both means there is no console at all; logging
    // then goes nowhere, which is not worth a panic.
    let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) }.is_ok()
        || unsafe { AllocConsole() }.is_ok();
    if !attached {
        return Console {
            ansi: false,
            _devices: Vec::new(),
        };
    }

    let devices = reopen_std_handles();
    // The console must decode our bytes as UTF-8 before anything is written: a non-UTF-8 OEM
    // code page (866 on a Russian system) turns any non-ASCII character in a log field into
    // mojibake, even though every message this program prints is ASCII.
    select_utf8_code_page();
    // Colours only if the output device is a console that accepted VT sequences. A failure here
    // — an old console host, a redirected stream — means plain text, never a colour code.
    let ansi = enable_virtual_terminal();

    Console {
        ansi,
        _devices: devices,
    }
}

/// Switches the console to UTF-8 for both output and input.
///
/// `tracing` writes UTF-8, but a Windows console decodes bytes with its OEM code page unless
/// told otherwise. That mismatch is what made non-ASCII text unreadable. A refusal is ignored:
/// the worst case is the previous behaviour, never a failure.
#[cfg(windows)]
fn select_utf8_code_page() {
    use windows::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};

    const CP_UTF8: u32 = 65001;
    unsafe {
        let _ = SetConsoleOutputCP(CP_UTF8);
        let _ = SetConsoleCP(CP_UTF8);
    }
}

/// Reports whether the process was started with a usable standard output.
#[cfg(windows)]
fn has_supplied_output() -> bool {
    use windows::Win32::System::Console::{GetStdHandle, STD_OUTPUT_HANDLE};

    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }.unwrap_or_default();
    !handle.is_invalid()
}

/// Reopens `CONOUT$`/`CONIN$` for the standard handles that are still missing.
///
/// A `windows`-subsystem process starts with invalid standard handles, so after attaching to a
/// console the output stream has to be repointed at that console or `tracing` would write into
/// nothing and "debug mode" would silently do nothing. This is the programmatic equivalent of
/// `freopen("CONOUT$", "w", stdout)`.
///
/// A handle that is already valid is left alone on purpose: `AttachConsole` and `AllocConsole`
/// are allowed to initialise the standard handles themselves (Wine's `AttachConsole` does), and
/// replacing a working handle would only risk losing whatever it already pointed at.
#[cfg(windows)]
fn reopen_std_handles() -> Vec<std::fs::File> {
    use windows::Win32::System::Console::{STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE};

    [
        (STD_OUTPUT_HANDLE, "CONOUT$"),
        (STD_ERROR_HANDLE, "CONOUT$"),
        (STD_INPUT_HANDLE, "CONIN$"),
    ]
    .into_iter()
    .filter_map(|(which, device)| install_console_handle(which, device))
    .collect()
}

/// Points `which` at `device` if it currently has no usable handle, returning the open file.
#[cfg(windows)]
fn install_console_handle(
    which: windows::Win32::System::Console::STD_HANDLE,
    device: &str,
) -> Option<std::fs::File> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{GetStdHandle, SetStdHandle};

    let current = unsafe { GetStdHandle(which) }.unwrap_or_default();
    if !current.is_invalid() {
        return None;
    }

    let file = open_console_device(device)?;
    let handle = HANDLE(file.as_raw_handle() as _);
    // On failure the file is dropped here, so nothing is left half-installed.
    unsafe { SetStdHandle(which, handle) }.ok()?;
    Some(file)
}

/// Opens a console device (`CONOUT$`, `CONIN$`).
///
/// These are device names, not files, so an ordinary `open` reaches the console driver.
#[cfg(windows)]
fn open_console_device(name: &str) -> Option<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(name)
        .ok()
}

/// Asks the console to interpret ANSI escape sequences, reporting whether it will.
///
/// A refusal is not an error: an old console host or a redirected stream simply gets plain
/// text. The mode is read first so that existing flags (`ENABLE_PROCESSED_OUTPUT`, line
/// wrapping) survive.
#[cfg(windows)]
fn enable_virtual_terminal() -> bool {
    use windows::Win32::System::Console::{
        CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle,
        STD_OUTPUT_HANDLE, SetConsoleMode,
    };

    let Ok(handle) = (unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }) else {
        return false;
    };
    if handle.is_invalid() {
        return false;
    }

    let mut mode = CONSOLE_MODE::default();
    if unsafe { GetConsoleMode(handle, &mut mode) }.is_err() {
        return false;
    }
    if mode.contains(ENABLE_VIRTUAL_TERMINAL_PROCESSING) {
        return true;
    }
    unsafe { SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) }.is_ok()
}

/// Host builds already have a console and no ANSI decision to make.
#[cfg(not(windows))]
fn attach_console() -> Console {
    Console { ansi: false }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn no_arguments_means_background_mode() {
        assert_eq!(
            parse_args(&args(&[])),
            Ok(Command::Run { debug: false }),
            "the default must not create a console"
        );
    }

    #[test]
    fn debug_flag_selects_console_mode() {
        assert_eq!(
            parse_args(&args(&["--debug"])),
            Ok(Command::Run { debug: true })
        );
    }

    #[test]
    fn help_and_version_win_over_debug() {
        assert_eq!(parse_args(&args(&["--debug", "--help"])), Ok(Command::Help));
        assert_eq!(parse_args(&args(&["--debug", "-h"])), Ok(Command::Help));
        assert_eq!(
            parse_args(&args(&["--debug", "--version"])),
            Ok(Command::Version)
        );
        assert_eq!(parse_args(&args(&["-V"])), Ok(Command::Version));
    }

    #[test]
    fn unknown_argument_is_an_error() {
        let err = parse_args(&args(&["--deubg"])).expect_err("a typo must not be ignored");
        assert!(err.contains("--deubg"), "{err}");
        assert!(parse_args(&args(&["debug"])).is_err());
    }

    #[test]
    fn a_state_is_reported_once_until_it_changes() {
        let mut reported = ReportedStates::default();
        assert!(reported.observe(42, LogKind::PollFailed));
        assert!(
            !reported.observe(42, LogKind::PollFailed),
            "the same state must stay silent on a retry"
        );

        // A different state is news.
        assert!(reported.observe(42, LogKind::IdentityUnavailable));
        assert!(!reported.observe(42, LogKind::IdentityUnavailable));

        // Coming back to an earlier state after a change is news again.
        assert!(reported.observe(42, LogKind::PollFailed));
    }

    #[test]
    fn states_of_different_instances_do_not_interfere() {
        let mut reported = ReportedStates::default();
        assert!(reported.observe(1, LogKind::PollFailed));
        assert!(reported.observe(2, LogKind::PollFailed));
        assert!(!reported.observe(1, LogKind::PollFailed));
    }

    #[test]
    fn forgetting_a_pid_makes_the_next_state_a_change_again() {
        let mut reported = ReportedStates::default();
        assert!(reported.observe(7, LogKind::PollFailed));
        reported.forget(7);
        assert!(reported.observe(7, LogKind::PollFailed));
    }

    #[test]
    fn a_persistent_verdict_is_announced_once() {
        // The bug this guards against: with "mutex found" tracked independently of the verdict, a
        // persistent `StillPresent` would announce the same findings on every retry.
        let mut reported = ReportedStates::default();
        assert!(
            reported.observe_presence(5, true),
            "the found level is news"
        );
        assert!(reported.observe(5, LogKind::StillPresent));
        assert!(
            !reported.observe_presence(5, true),
            "the mutex is still there - nothing changed"
        );
        assert!(
            !reported.observe(5, LogKind::StillPresent),
            "the same verdict on a retry must stay silent"
        );
    }

    #[test]
    fn a_recreated_mutex_is_reported_again() {
        // The game may re-create its mutex after it was destroyed; the second destruction must be
        // visible even though the verdict (`Destroyed`) is the same as last time.
        let mut reported = ReportedStates::default();
        assert!(reported.observe_presence(6, true));
        assert!(reported.observe(6, LogKind::Destroyed));

        assert!(
            reported.observe_presence(6, false),
            "the mutex is gone, so the level changes"
        );
        assert!(reported.observe(6, LogKind::NotFound));

        // A new mutex appeared: the level changes and re-arms the verdict.
        assert!(reported.observe_presence(6, true));
        assert!(
            reported.observe(6, LogKind::Destroyed),
            "a second destruction is news even though the verdict repeats"
        );
    }

    #[test]
    fn a_failure_is_one_state_whatever_its_code() {
        let mut reported = ReportedStates::default();
        assert!(reported.observe(9, LogKind::Failed));
        assert!(
            !reported.observe(9, LogKind::Failed),
            "a retry failing again is the same non-progress, not news"
        );
    }

    #[test]
    fn a_pass_verdict_does_not_mask_an_identity_failure() {
        // Separate recorders: these two conditions alternate, and sharing one would make a
        // permanently unreadable identity look like news on every retry.
        let mut passes = ReportedStates::default();
        let mut checks = ReportedStates::default();
        assert!(passes.observe(3, LogKind::NotFound));
        assert!(checks.observe(3, LogKind::IdentityUnavailable));
        assert!(!passes.observe(3, LogKind::NotFound));
        assert!(!checks.observe(3, LogKind::IdentityUnavailable));
    }
}
