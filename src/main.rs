#![allow(dead_code, unused_variables)]

mod bloodhound;
mod commands;
mod config;
mod connection;
mod errors;
mod formatters;
mod network;
mod utils;

use clap::Parser;
use commands::Cli;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    let filter = match cli.verbose.as_str() {
        "QUIET" => "error",
        "INFO" => "info",
        "DEBUG" => "debug",
        "TRACE" => "trace",
        _ => "info",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter)),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    let conn = connection::ConnectionHandler::from_cli(&cli)?;

    if cli.json {
        commands::dispatch_json(&cli, conn).await
    } else {
        commands::dispatch(&cli, conn).await
    }
}
