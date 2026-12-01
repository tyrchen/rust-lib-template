//! Tracing subscriber setup for the server.

use anyhow::{Error, Result};
use tracing_subscriber::{EnvFilter, fmt};

/// Filter used when `RUST_LOG` is not set.
const DEFAULT_FILTER: &str = "info";

/// Installs the global tracing subscriber. `RUST_LOG` overrides [`DEFAULT_FILTER`].
///
/// # Errors
///
/// Returns an error if the filter directive is invalid or a global subscriber is already set.
pub(crate) fn init() -> Result<()> {
    let filter =
        EnvFilter::try_from_default_env().or_else(|_| EnvFilter::try_new(DEFAULT_FILTER))?;
    fmt()
        .with_env_filter(filter)
        .try_init()
        .map_err(Error::from_boxed)
}
