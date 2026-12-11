//! Identity of a *process instance*.
//!
//! A PID alone is not an identity: Windows reuses PIDs, so a game restarted quickly can
//! inherit the PID of the instance that just exited. Pairing the PID with the creation
//! time makes the pair stable for the lifetime of the instance.

use std::collections::HashSet;

/// Creation time of a process instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum StartTime {
    /// `CreationTime` from `GetProcessTimes`, in 100-nanosecond intervals since 1601-01-01.
    ///
    /// The raw FILETIME tick is kept instead of a `Duration`/`SystemTime` because it is the
    /// exact value Windows compares against, and because no clock conversion is needed to
    /// decide "is this the same instance?".
    Ticks(u64),
    /// The creation time could not be read; such an identity cannot be tracked.
    Unknown,
}

/// Identity of one process instance.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start: StartTime,
}

impl ProcessIdentity {
    /// Returns `false` for identities that must never enter the tracking set.
    pub fn is_usable(&self) -> bool {
        !matches!(self.start, StartTime::Unknown)
    }
}

/// Set of process instances that have already been reported to the caller.
#[derive(Debug, Default)]
pub struct SeenSet {
    seen: HashSet<ProcessIdentity>,
}

impl SeenSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `identity` and reports whether it is a *new*, trackable instance.
    ///
    /// Unusable identities (unknown start time) are never stored, so a caller that keeps
    /// polling cannot be flooded with repeats of a process it cannot identify.
    pub fn observe(&mut self, identity: ProcessIdentity) -> bool {
        if !identity.is_usable() {
            return false;
        }
        self.seen.insert(identity)
    }

    /// Drops `identity` so that a later observation counts as new again.
    pub fn forget(&mut self, identity: ProcessIdentity) {
        self.seen.remove(&identity);
    }

    pub fn contains(&self, identity: &ProcessIdentity) -> bool {
        self.seen.contains(identity)
    }

    /// Drops every tracked identity for which `is_live` returns `false` and returns them.
    pub fn forget_missing(
        &mut self,
        mut is_live: impl FnMut(&ProcessIdentity) -> bool,
    ) -> Vec<ProcessIdentity> {
        let mut removed = Vec::new();
        self.seen.retain(|identity| {
            if is_live(identity) {
                true
            } else {
                removed.push(*identity);
                false
            }
        });
        removed
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}
