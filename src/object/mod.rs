//! Named-mutex destruction: table snapshot, handle probes and the pass that ties them together.
//!
//! The game client guards its single-instance lock with a named mutex (`wgc_game_mtx` for
//! `WorldOfTanks.exe`, `lgc_game_mtx` for `Tanki.exe`). The mutex lives only as long as some
//! handle refers to it, so closing every handle that the game holds is what actually lifts the
//! lock — the object is never re-created here.
//!
//! Module split:
//!
//! * [`table`] — the global handle-table snapshot and the `repr(C)` layout of its entries;
//! * [`query`] — `OpenProcess`/`DuplicateHandle`/`NtQueryObject` on one target process;
//! * [`scanner`] — orchestration over the [`table::HandleTable`] and [`query::HandleProbe`]
//!   traits, so the pass can be driven by fakes on Linux.

pub mod query;
pub mod scanner;
pub mod table;
pub mod types;

pub use self::scanner::destroy_mutex_for;
pub use self::types::{
    DestroyOutcome, DestroyStatus, HandleAccess, MutantInfo, ObjectKind, ProcessAccess, ScanOutcome,
};
