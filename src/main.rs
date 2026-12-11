//! Console entry point: watch the process list and schedule a delayed scan per instance.
//!
//! Stage 1 has no object scanner, so the delayed step only re-confirms that the instance is
//! still alive and logs a placeholder. Everything here is wiring: discovery lives in
//! `game_mutex_monitor::process`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Duration;

use tracing::{debug, error, info, warn};

use game_mutex_monitor::config::{POLL_INTERVAL_ACTIVE, POLL_INTERVAL_IDLE, match_game};
use game_mutex_monitor::identity::ProcessIdentity;
use game_mutex_monitor::logger;
use game_mutex_monitor::process::monitor::{PollingProcessSource, query_identity};
use game_mutex_monitor::process::{ProcessEvent, ProcessEventSource, ProcessSnapshot};

/// Upper bound on simultaneously waiting tasks.
///
/// Two game clients are expected; the bound only exists so an unexpected burst of instances
/// cannot create an unbounded number of threads.
const MAX_ACTIVE_TASKS: usize = 8;

fn main() {
    if let Err(err) = logger::init() {
        eprintln!("game_mutex_monitor: logger initialisation failed: {err}");
    }

    let mut source = PollingProcessSource::new();
    let active: Arc<Mutex<HashSet<ProcessIdentity>>> = Arc::new(Mutex::new(HashSet::new()));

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
                            info!(pid = identity.pid, "process exited");
                        }
                    }
                }
            }
            Err(err) => warn!(error = %err, "process poll failed"),
        }

        let interval = if source.tracked() > 0 {
            POLL_INTERVAL_ACTIVE
        } else {
            POLL_INTERVAL_IDLE
        };
        thread::sleep(interval);
    }
}

/// Starts the delayed step for `snapshot`, unless a task for the same instance is queued.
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

    let active_guard = Arc::clone(active);
    let spawned = thread::Builder::new()
        .name(format!("scan-{}", identity.pid))
        .spawn(move || {
            run_delayed_scan(identity, game.delay);
            lock_active(&active_guard).remove(&identity);
        });

    if let Err(err) = spawned {
        warn!(pid = identity.pid, error = %err, "task thread could not be started");
        lock_active(active).remove(&identity);
    }
}

/// Waits for the configured delay, then re-checks that the instance is still the same one.
fn run_delayed_scan(identity: ProcessIdentity, delay: Duration) {
    thread::sleep(delay);

    match query_identity(identity.pid) {
        Ok(current) if current == identity => {
            info!(
                pid = identity.pid,
                "scan placeholder: scanner not implemented yet"
            );
        }
        Ok(_) => info!(pid = identity.pid, "skipped: process exited during delay"),
        // A process that vanished during the delay is the expected race, not a fault.
        Err(err) if err.is_process_gone() => {
            info!(pid = identity.pid, "skipped: process exited during delay");
        }
        Err(err) => {
            warn!(pid = identity.pid, error = %err, "skipped: instance could not be re-checked")
        }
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
