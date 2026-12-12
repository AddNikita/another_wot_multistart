//! Windows-only discovery checks, meant to run under Wine:
//!
//! ```text
//! WINEPREFIX=$HOME/.wineprefix-gmm cargo test --target x86_64-pc-windows-gnu
//! ```
//!
//! The configured image names cannot be produced any other way on a test host, so a helper
//! process is started from a copy of the monitor binary renamed to `Tanki.exe`. Each helper
//! gets its own directory, and is killed and removed when the test returns.
#![cfg(windows)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use another_wot_multistart::config::match_game;
use another_wot_multistart::identity::ProcessIdentity;
use another_wot_multistart::process::monitor::{PollingProcessSource, query_identity};
use another_wot_multistart::process::{ProcessEvent, ProcessEventSource, ProcessSnapshot};

const TICK_PAUSE: Duration = Duration::from_millis(120);
const WAIT_BUDGET: Duration = Duration::from_secs(10);
/// Extra ticks observed after the first `Started`, to catch per-tick duplicates.
const SETTLE_TICKS: usize = 12;

/// Monotonic suffix, because tests inside one binary share the process id.
static HELPER_SEQ: AtomicU32 = AtomicU32::new(0);

/// Running copy of the monitor executable named like a tracked game.
struct FakeGame {
    child: Child,
    dir: std::path::PathBuf,
}

impl FakeGame {
    fn spawn() -> Self {
        let source = Path::new(env!("CARGO_BIN_EXE_another_wot_multistart"));
        let seq = HELPER_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "game-mutex-monitor-test-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir for the fake game must be creatable");
        let path = dir.join("Tanki.exe");
        fs::copy(source, &path).unwrap_or_else(|err| {
            panic!(
                "copying {} to {} failed: {err}",
                source.display(),
                path.display()
            )
        });

        let child = Command::new(&path)
            .env("RUST_LOG", "off")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| panic!("spawning {} failed: {err}", path.display()));

        Self { child, dir }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for FakeGame {
    fn drop(&mut self) {
        self.kill();
        // The image can only be removed once the helper is gone; failures here are cosmetic.
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Drains one tick into `started`/`exited`.
fn tick(
    source: &mut PollingProcessSource,
    started: &mut Vec<ProcessSnapshot>,
    exited: &mut Vec<ProcessIdentity>,
) {
    let events = source.next().expect("process poll must succeed");
    for event in events {
        match event {
            ProcessEvent::Started(snapshot) => started.push(snapshot),
            ProcessEvent::Exited(identity) => exited.push(identity),
        }
    }
}

/// Polls until `condition` holds or the budget runs out, recording every event seen.
fn poll_until(
    source: &mut PollingProcessSource,
    started: &mut Vec<ProcessSnapshot>,
    exited: &mut Vec<ProcessIdentity>,
    budget: Duration,
    mut condition: impl FnMut(&[ProcessSnapshot], &[ProcessIdentity]) -> bool,
) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        tick(source, started, exited);
        if condition(started, exited) {
            return true;
        }
        thread::sleep(TICK_PAUSE);
    }
    false
}

#[test]
fn initial_enumeration_succeeds() {
    let mut source = PollingProcessSource::new();
    let snapshots = source.initial().expect("initial enumeration must not fail");

    for snapshot in &snapshots {
        assert!(
            match_game(&snapshot.image_name).is_some(),
            "only configured games may be reported, got {:?}",
            snapshot.image_name
        );
        assert!(
            snapshot.identity.is_usable(),
            "reported identity must be usable"
        );
    }
}

#[test]
fn own_identity_is_usable_and_stable() {
    let pid = std::process::id();
    let first = query_identity(pid).expect("own process must be queryable");
    let second = query_identity(pid).expect("own process must be queryable twice");

    assert_eq!(
        first, second,
        "creation time of a live process must not change"
    );
    assert!(
        first.is_usable(),
        "creation time of a live process must be readable"
    );
}

#[test]
fn started_event_is_reported_once_per_instance() {
    let mut source = PollingProcessSource::new();
    // Baseline taken before the helper exists, so the helper can only appear as `Started`.
    let baseline = source.initial().expect("initial enumeration must not fail");

    let mut game = FakeGame::spawn();
    let pid = game.pid();
    assert!(
        !baseline.iter().any(|snapshot| snapshot.identity.pid == pid),
        "helper pid {pid} appeared in the baseline snapshot; test setup is racy"
    );

    let mut started = Vec::new();
    let mut exited = Vec::new();
    let detected = poll_until(
        &mut source,
        &mut started,
        &mut exited,
        WAIT_BUDGET,
        |started, _| started.iter().any(|snapshot| snapshot.identity.pid == pid),
    );
    assert!(
        detected,
        "helper pid {pid} was not detected within {WAIT_BUDGET:?}; started: {started:?}"
    );

    // Keep ticking: a duplicate would be reported once per tick, so a handful is plenty.
    for _ in 0..SETTLE_TICKS {
        tick(&mut source, &mut started, &mut exited);
        thread::sleep(TICK_PAUSE);
    }

    let for_pid: Vec<&ProcessSnapshot> = started
        .iter()
        .filter(|snapshot| snapshot.identity.pid == pid)
        .collect();
    assert_eq!(
        for_pid.len(),
        1,
        "exactly one Started event expected for pid {pid}, got {for_pid:?}"
    );
    assert_eq!(
        for_pid[0].image_name,
        OsStr::new("Tanki.exe"),
        "helper must be seen under its copied image name"
    );
    assert!(
        !exited.iter().any(|identity| identity.pid == pid),
        "a live helper must not be reported as exited"
    );

    // The general invariant: no identity is ever reported as started twice.
    let mut per_identity: HashMap<ProcessIdentity, usize> = HashMap::new();
    for snapshot in &started {
        *per_identity.entry(snapshot.identity).or_default() += 1;
    }
    assert!(
        per_identity.values().all(|count| *count == 1),
        "no identity may be reported as started twice: {per_identity:?}"
    );

    game.kill();
}

#[test]
fn exit_is_reported_after_the_instance_disappears() {
    let mut game = FakeGame::spawn();
    let pid = game.pid();
    let mut source = PollingProcessSource::new();
    let mut started = Vec::new();
    let mut exited = Vec::new();

    let baseline = source.initial().expect("initial enumeration must not fail");
    if !baseline.iter().any(|snapshot| snapshot.identity.pid == pid) {
        // The helper may not have been mapped yet; learn about it while it is still alive.
        let detected = poll_until(
            &mut source,
            &mut started,
            &mut exited,
            WAIT_BUDGET,
            |started, _| started.iter().any(|snapshot| snapshot.identity.pid == pid),
        );
        assert!(
            detected,
            "helper pid {pid} must be detected before it exits"
        );
    }

    game.kill();

    let gone = poll_until(
        &mut source,
        &mut started,
        &mut exited,
        WAIT_BUDGET,
        |_, exited| exited.iter().any(|identity| identity.pid == pid),
    );
    assert!(
        gone,
        "exit of pid {pid} must be reported; exited: {exited:?}"
    );

    let exits_for_pid = exited.iter().filter(|identity| identity.pid == pid).count();
    assert_eq!(
        exits_for_pid, 1,
        "an instance must be reported as exited once"
    );
}
