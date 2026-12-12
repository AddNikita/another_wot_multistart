//! Destruction of a named mutex held by the test process itself, meant to run under Wine:
//!
//! ```text
//! WINEPREFIX=$HOME/.wineprefix-gpm cargo test --target x86_64-pc-windows-gnu
//! ```
//!
//! The proof of destruction is always the same: after the pass, `OpenMutexW` for the same name
//! must fail. A named object disappears when its last handle is closed, so "cannot open it any
//! more" is exactly "no handle is left".
//!
//! Every test scans its own process, so the tests are serialised: a pattern matches every handle
//! of this process whose name contains it, and two tests running at once would destroy each
//! other's mutexes.

#![cfg(windows)]

use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, HANDLE, WIN32_ERROR};
use windows::Win32::System::Threading::{CreateMutexW, OpenMutexW, SYNCHRONIZATION_ACCESS_RIGHTS};
use windows::core::PCWSTR;

use another_wot_multistart::object::{DestroyStatus, destroy_mutex_for};

/// `MUTEX_MODIFY_STATE`, the only right `OpenMutexW` needs to prove the object exists.
const MUTEX_MODIFY_STATE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0001);
/// `SYNCHRONIZE`.
const SYNCHRONIZE: SYNCHRONIZATION_ACCESS_RIGHTS = SYNCHRONIZATION_ACCESS_RIGHTS(0x0010_0000);

/// A pass is expected to be fast; the budget only bounds a pathological hang.
const BUDGET: Duration = Duration::from_secs(10);

/// Serialises the tests in this binary; see the module comment.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A named mutex created by this test, with the handle that keeps it alive.
struct TestMutex {
    handle: Option<HANDLE>,
}

impl TestMutex {
    /// Creates `name` and keeps the returned handle.
    ///
    /// The name buffer can be dropped once the call returns: the kernel copies the string.
    fn create(name: &str) -> Self {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe { CreateMutexW(None, false, PCWSTR(wide.as_ptr())) }
            .unwrap_or_else(|err| panic!("CreateMutexW({name}) failed: {err}"));
        Self {
            handle: Some(handle),
        }
    }

    /// Opens `name` if the object still exists.
    fn open(name: &str) -> Option<HANDLE> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        match unsafe {
            OpenMutexW(
                MUTEX_MODIFY_STATE | SYNCHRONIZE,
                false,
                PCWSTR(wide.as_ptr()),
            )
        } {
            Ok(handle) => Some(handle),
            Err(err) => {
                // Only "there is no such object" is a meaningful negative; anything else would
                // make the assertion below pass for the wrong reason.
                let code = WIN32_ERROR::from_error(&err)
                    .map(|code| code.0)
                    .unwrap_or_default();
                assert_eq!(
                    code, ERROR_FILE_NOT_FOUND.0,
                    "OpenMutexW({name}) failed for an unexpected reason: {err}"
                );
                None
            }
        }
    }

    /// Reports whether the object behind `name` still exists, closing the probe handle.
    fn exists(name: &str) -> bool {
        match Self::open(name) {
            Some(handle) => {
                let _ = unsafe { CloseHandle(handle) };
                true
            }
            None => false,
        }
    }

    /// Forgets the handle after a pass closed it, so `Drop` cannot close an unrelated handle
    /// that has meanwhile reused the same value.
    fn disarm(&mut self) {
        self.handle = None;
    }
}

impl Drop for TestMutex {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = unsafe { CloseHandle(handle) };
        }
    }
}

/// Unique name, because a failed run can leave an object behind for a moment.
fn unique_name(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{}_{seq}", std::process::id())
}

#[test]
fn destroys_a_named_mutex_held_by_this_process() {
    let _serial = serial();
    let name = unique_name("wgc_game_mtx_test");
    let mut mutex = TestMutex::create(&name);

    // The object must exist before the pass, otherwise the test would prove nothing.
    assert!(TestMutex::exists(&name), "the test mutex was not created");

    let outcome = destroy_mutex_for(std::process::id(), &["wgc_game_mtx"], BUDGET);

    assert_eq!(
        outcome.status,
        DestroyStatus::Destroyed,
        "pass outcome: {outcome:?}"
    );
    assert!(
        outcome.attempted >= 1,
        "at least one handle must have been closed: {outcome:?}"
    );
    assert_eq!(
        outcome.destroyed, outcome.attempted,
        "every attempted handle must have been closed: {outcome:?}"
    );
    assert!(
        outcome
            .scan
            .findings
            .iter()
            .any(|finding| finding.full_name.contains(&name)),
        "the pass must report the mutex it destroyed: {outcome:?}"
    );

    // The handle in this process is gone now, so `Drop` must not close the value again.
    mutex.disarm();

    assert!(
        !TestMutex::exists(&name),
        "the mutex object still exists after the pass closed every handle"
    );
}

#[test]
fn a_non_matching_pattern_leaves_the_mutex_alone() {
    let _serial = serial();
    let name = unique_name("other_mtx_test");
    let _mutex = TestMutex::create(&name);

    let outcome = destroy_mutex_for(std::process::id(), &["wgc_game_mtx"], BUDGET);

    assert_eq!(
        outcome.status,
        DestroyStatus::NotFound,
        "pass outcome: {outcome:?}"
    );
    assert_eq!(
        outcome.attempted, 0,
        "nothing may be closed when no name matches: {outcome:?}"
    );
    assert!(
        TestMutex::exists(&name),
        "the unrelated mutex must survive a pass for another pattern"
    );
}

#[test]
fn every_handle_on_one_mutex_is_closed() {
    let _serial = serial();
    let name = unique_name("wgc_game_mtx_multi");
    let mut first = TestMutex::create(&name);
    let second = TestMutex::open(&name).expect("a second handle on the same mutex");
    assert_ne!(
        second,
        first.handle.expect("first handle"),
        "the test needs two distinct handles"
    );

    let outcome = destroy_mutex_for(std::process::id(), &["wgc_game_mtx"], BUDGET);

    assert_eq!(
        outcome.status,
        DestroyStatus::Destroyed,
        "pass outcome: {outcome:?}"
    );
    // Two handles on one object, both held by this process: both have to go, otherwise the
    // object survives the first close and the verification step must say `StillPresent`.
    assert_eq!(
        outcome.attempted, 2,
        "both handles on the same mutex must be closed: {outcome:?}"
    );
    assert_eq!(outcome.destroyed, 2, "pass outcome: {outcome:?}");

    first.disarm();
    // `second` was closed by the pass. It is a plain `HANDLE` without a `Drop` impl, so leaving
    // it alone is exactly right: closing the value again could hit a recycled handle.

    assert!(
        !TestMutex::exists(&name),
        "the mutex object still exists with both handles closed"
    );
}
