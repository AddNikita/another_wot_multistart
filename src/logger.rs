//! Tracing setup.
//!
//! Log keys follow the plan (§12): short lowercase event messages with structured fields
//! such as `pid=` and `delay_ms=`, so records stay greppable.
//!
//! The subscriber is installed **only** in `--debug` mode. A background run never calls
//! [`init`], so no writer exists and every `tracing` macro is a no-op: nothing is printed and
//! no console is touched (ADR 0007).
//!
//! The writer is the process standard output. In `--debug` mode `main` has already replaced
//! that standard handle with a freshly opened `CONOUT$` (the inherited one is invalid for a
//! `windows`-subsystem process), so records land on the console that `main` attached to. Going
//! through `stdout` instead of a raw `CONOUT$` file keeps Rust's UTF-16 console conversion, so
//! non-ASCII text in log fields is not mangled by the console code page.

use tracing_subscriber::EnvFilter;

/// Filter used when `RUST_LOG` is absent or empty.
const DEFAULT_FILTER: &str = "info";

/// Installs the global subscriber, with ANSI colours when `colors` is true.
///
/// `colors` is not a taste switch: the caller passes `true` only after the console accepted
/// `ENABLE_VIRTUAL_TERMINAL_PROCESSING`. Escape sequences written to a console without VT
/// support, or to a redirected stream, are garbage, so a refusal degrades to plain text here
/// rather than being overridden by a default.
///
/// Returns the error if a subscriber is already installed, instead of panicking, so that
/// tests can call this defensively.
pub fn init(colors: bool) -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(colors)
        .try_init()
}
