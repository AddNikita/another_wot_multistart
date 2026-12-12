//! Instance-identity de-duplication: one instance must yield exactly one event.

use another_wot_multistart::identity::{ProcessIdentity, SeenSet, StartTime};

fn instance(pid: u32, ticks: u64) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        start: StartTime::Ticks(ticks),
    }
}

#[test]
fn duplicate_identity_is_reported_once() {
    let mut seen = SeenSet::new();
    let identity = instance(1234, 100);

    assert!(seen.observe(identity), "first observation must be new");
    assert!(
        !seen.observe(identity),
        "repeat observation must not be new"
    );
    assert!(!seen.observe(identity), "third observation must not be new");
    assert_eq!(seen.len(), 1);
}

#[test]
fn same_pid_with_other_start_is_a_new_instance() {
    let mut seen = SeenSet::new();

    assert!(seen.observe(instance(1234, 100)));
    assert!(
        seen.observe(instance(1234, 200)),
        "a reused PID with a different creation time is a new instance"
    );
    assert_eq!(seen.len(), 2);
}

#[test]
fn unknown_start_never_enters_the_set() {
    let mut seen = SeenSet::new();
    let unusable = ProcessIdentity {
        pid: 4242,
        start: StartTime::Unknown,
    };

    assert!(!unusable.is_usable());
    assert!(!seen.observe(unusable));
    assert!(
        !seen.observe(unusable),
        "an unusable identity must not be logged every tick"
    );
    assert!(seen.is_empty(), "unusable identity must not be stored");
}

#[test]
fn observed_identity_is_usable() {
    assert!(instance(1, 0).is_usable());
}

#[test]
fn forget_allows_a_second_event_for_the_same_identity() {
    let mut seen = SeenSet::new();
    let identity = instance(777, 55);

    assert!(seen.observe(identity));
    seen.forget(identity);
    assert!(seen.is_empty());
    assert!(
        seen.observe(identity),
        "after forget the instance counts as new again"
    );
}

#[test]
fn forget_missing_reports_exactly_the_dead_instances() {
    let mut seen = SeenSet::new();
    let alive = instance(10, 1);
    let dead = instance(11, 2);

    seen.observe(alive);
    seen.observe(dead);

    let removed = seen.forget_missing(|identity| *identity == alive);

    assert_eq!(removed, vec![dead]);
    assert!(seen.contains(&alive));
    assert!(!seen.contains(&dead));
    assert_eq!(seen.len(), 1);
}

#[test]
fn forget_missing_on_an_empty_set_reports_nothing() {
    let mut seen = SeenSet::new();
    assert!(seen.forget_missing(|_| true).is_empty());
}
