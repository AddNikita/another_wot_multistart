//! Library entry point for the game mutex monitor.
//!
//! The binary in `src/main.rs` only wires the pieces together; everything testable lives
//! here so that host builds (`cargo test` without `--target`) can exercise the logic.

pub mod config;
pub mod error;
pub mod identity;
pub mod logger;
pub mod object;
pub mod process;
pub mod security;
