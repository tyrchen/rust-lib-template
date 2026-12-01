//! Entry point for the {{ project-name }} server.

mod telemetry;

use {{ crate_name }}_core::VERSION;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    telemetry::init()?;
    tracing::info!(version = VERSION, "server started");
    Ok(())
}
