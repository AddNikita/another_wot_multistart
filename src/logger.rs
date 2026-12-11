//! Tracing setup.
//!
//! Log keys follow the plan (§12): short lowercase event messages with structured fields
//! such as `pid=` and `delay_ms=`, so records stay greppable.

use tracing_subscriber::EnvFilter;

/// Filter used when `RUST_LOG` is absent or empty.
const DEFAULT_FILTER: &str = "info";

/// Installs the global subscriber.
///
/// Returns the error if a subscriber is already installed, instead of panicking, so that
/// tests can call this defensively.
pub fn init() -> Result<(), Box<dyn std::error::Error + Send + Sync + 'static>> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(DEFAULT_FILTER));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init()
}
