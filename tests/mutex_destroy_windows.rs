//! Cross-process destruction: a child process holds the mutex, the parent destroys it.
//!
//! ```text
//! WINEPREFIX=$HOME/.wineprefix-gmm cargo test --target x86_64-pc-windows-gnu
//! ```
//!
//! The parent re-executes this test binary with `GMM_CHILD_MUTEX=<name>` and runs the
//! `child_holds_mutex` test, which is a no-op unless that variable is set. The child prints its
//! own pid and then blocks; the parent reads the pid and destroys the mutex from *its* process.
//!
//! This is the case that matters in production — the game is a different process — and the only
//! one that exercises `OpenProcess(PROCESS_DUP_HANDLE)` plus a cross-process
//! `DuplicateHandle(..., DUPLICATE_CLOSE_SOURCE)`.

#![cfg(windows)]

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, WIN32_ERROR};
use windows::Win32::System::Threading::{CreateMutexW, OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS};
use windows::core::PCWSTR;

use another_wot_multistart::object::{DestroyStatus, destroy_mutex_for};

/// Environment variable that turns the helper test into the mutex-holding child.
const CHILD_ENV: &str = "GMM_CHILD_MUTEX";

/// `MUTEX_MODIFY_STATE`.
const MUTEX_MODIFY_STATE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0001);
/// `SYNCHRONIZE`.
const SYNCHRONIZE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);

/// How long the parent waits for the child to report its pid.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(20);
/// Budget for the destroy pass itself.
const PASS_BUDGET: Duration = Duration::from_secs(15);

/// Reports whether the object named `name` still exists.
fn mutex_exists(name: &str) -> bool {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    match unsafe {
        OpenMutexW(
            MUTEX_MODIFY_STATE | SYNCHRONIZE,
            false,
            PCWSTR(wide.as_ptr()),
        )
    } {
        Ok(handle) => {
            let _ = unsafe { CloseHandle(handle) };
            true
        }
        Err(err) => {
            // Only "no such object" counts as absence; anything else must not pass silently.
            let code = WIN32_ERROR::from_error(&err)
                .map(|code| code.0)
                .unwrap_or_default();
            assert_eq!(
                code, ERROR_FILE_NOT_FOUND.0,
                "OpenMutexW({name}) failed for an unexpected reason: {err}"
            );
            false
        }
    }
}

/// The child half: creates the mutex, announces its pid, and blocks until killed.
///
/// Runs as an ordinary test in the parent process too, where the environment variable is absent
/// and it returns immediately. That is deliberate: the parent selects it by name, so it must
/// exist in the same binary.
#[test]
fn child_holds_mutex() {
    let Ok(name) = std::env::var(CHILD_ENV) else {
        return;
    };

    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) }
        .unwrap_or_else(|err| panic!("child: CreateMutexW({name}) failed: {err}"));

    // The parent parses this line, so it must be flushed before the child blocks.
    println!("GMM_CHILD_PID={}", std::process::id());
    use std::io::Write;
    let _ = std::io::stdout().flush();

    // Hold the handle until the parent kills the process. A timeout keeps a stray child from
    // living forever if the parent dies first.
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    let _ = unsafe { CloseHandle(handle) };
}

/// A child process running [`child_holds_mutex`], killed and reaped on drop.
struct ChildHolder {
    child: Child,
    pid: u32,
}

impl ChildHolder {
    /// Starts the child and waits for it to report the pid it holds the mutex under.
    fn spawn(name: &str) -> Self {
        let exe = std::env::current_exe().expect("the test binary path must be known");
        let mut child = Command::new(&exe)
            .args([
                "--exact",
                "child_holds_mutex",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, name)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| panic!("spawning {} failed: {err}", exe.display()));

        let stdout = child.stdout.take().expect("stdout was piped");
        let mut reader = BufReader::new(stdout);
        let pid = read_child_pid(&mut reader).unwrap_or_else(|| {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child did not report its pid within {HANDSHAKE_BUDGET:?}")
        });

        Self { child, pid }
    }
}

impl Drop for ChildHolder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Marker the child prints before blocking.
const PID_MARKER: &str = "GMM_CHILD_PID=";

/// Reads lines from the child until the pid marker appears.
///
/// The marker is searched for anywhere in the line, not only at its start: the test harness
/// prints `test child_holds_mutex ... ` without a trailing newline, so the child's `println!`
/// lands on the same line as the harness's own progress output.
fn read_child_pid(reader: &mut impl BufRead) -> Option<u32> {
    let deadline = Instant::now() + HANDSHAKE_BUDGET;
    let mut line = String::new();
    while Instant::now() < deadline {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => return None,
            Ok(_) => {
                if let Some(start) = line.find(PID_MARKER) {
                    let rest = &line[start + PID_MARKER.len()..];
                    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                    if let Ok(pid) = digits.parse() {
                        return Some(pid);
                    }
                }
            }
            Err(_) => return None,
        }
    }
    None
}

#[test]
fn destroys_a_mutex_held_by_another_process() {
    let name = format!("wgc_game_mtx_xproc_{}", std::process::id());
    let holder = ChildHolder::spawn(&name);

    // The object is now owned by the child, not by us.
    assert!(
        mutex_exists(&name),
        "the child did not create the mutex {name}"
    );

    let outcome = destroy_mutex_for(holder.pid, &["wgc_game_mtx"], PASS_BUDGET);

    assert_eq!(
        outcome.status,
        DestroyStatus::Destroyed,
        "cross-process pass outcome: {outcome:?}"
    );
    assert_eq!(
        outcome.attempted, 1,
        "exactly the child's single handle must be closed: {outcome:?}"
    );
    assert_eq!(outcome.destroyed, 1, "pass outcome: {outcome:?}");
    assert!(
        outcome
            .scan
            .findings
            .iter()
            .all(|finding| finding.owner_pid == holder.pid),
        "every finding must be attributed to the child: {outcome:?}"
    );

    assert!(
        !mutex_exists(&name),
        "the mutex object still exists after its only handle was closed"
    );

    // The child is still alive: closing its handle is not killing it.
    let mut holder = holder;
    assert!(
        holder
            .child
            .try_wait()
            .expect("try_wait must work")
            .is_none(),
        "the holder process must survive the pass"
    );
}

#[test]
fn a_mutex_of_a_live_process_is_not_reported_missing() {
    // Sanity check for the previous test's negative assertion: the same probe must see a mutex
    // that is still held, otherwise "it is gone" would be meaningless.
    let name = format!("lgc_game_mtx_xproc_{}", std::process::id());
    let holder = ChildHolder::spawn(&name);
    assert!(
        mutex_exists(&name),
        "the child did not create the mutex {name}"
    );

    // A pattern that does not match must leave the object alone.
    let outcome = destroy_mutex_for(holder.pid, &["wgc_game_mtx"], PASS_BUDGET);
    assert_eq!(
        outcome.status,
        DestroyStatus::NotFound,
        "pass outcome: {outcome:?}"
    );
    assert!(mutex_exists(&name), "a mutex for another game must survive");
}
