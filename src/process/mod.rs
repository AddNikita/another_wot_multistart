//! Process discovery: the event source interface and its polling implementation.

pub mod monitor;

use std::ffi::OsString;
use std::fmt;

pub use self::monitor::PollingProcessSource;
use crate::error::MonitorError;
use crate::identity::ProcessIdentity;

/// One target process instance observed in a snapshot.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProcessSnapshot {
    pub identity: ProcessIdentity,
    pub image_name: OsString,
}

impl fmt::Display for ProcessSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} pid={}",
            self.image_name.to_string_lossy(),
            self.identity.pid
        )
    }
}

/// Change reported by [`ProcessEventSource::next`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ProcessEvent {
    /// A target instance that was not reported before.
    Started(ProcessSnapshot),
    /// A previously reported instance that is gone.
    Exited(ProcessIdentity),
}

/// Source of process start/exit events.
///
/// The trait exists so polling can later be replaced by ETW, and so tests can substitute
/// a scripted source without touching the task logic.
pub trait ProcessEventSource {
    /// Currently running target instances. Called once after startup.
    fn initial(&mut self) -> Result<Vec<ProcessSnapshot>, MonitorError>;

    /// Changes since the previous call. May be empty.
    fn next(&mut self) -> Result<Vec<ProcessEvent>, MonitorError>;
}
