//! Command-line entrypoint for `rustaud`.

use std::path::PathBuf;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use rustaud_ast::LanguageRegistry;
use rustaud_core::Correlator;
use rustaud_ingest::{IngestConfig, ingest_artifacts};
use rustaud_report::{export_experimental_json, export_sarif_v2_1_0};
use rustaud_rules::CrossLayerCorrelator;

/// Supported output formats for scan results.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    /// SARIF v2.1.0 for CI/CD integration.
    Sarif,
    /// Structured JSON for experimental metrics.
    Json,
}

/// Unified contextual static analysis engine for software supply chain security.
#[derive(Debug, Parser)]
#[command(name = "rustaud", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a repository directory or file.
    Scan {
        /// Target path to analyze.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
        /// Include Git commit history via `gix`.
        #[arg(long, default_value_t = false)]
        git_history: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            format,
            git_history,
        } => {
            let started = Instant::now();
            let mut config = IngestConfig::new(path);
            config.scan_git_history = git_history;

            let _artifacts =
                ingest_artifacts(&config).context("failed to ingest repository artifacts")?;
            let _registry = LanguageRegistry::new();
            let mut findings = Vec::new();

            CrossLayerCorrelator::new().correlate(&mut findings);
            let elapsed_ms = started.elapsed().as_millis() as u64;

            let rendered = match format {
                OutputFormat::Sarif => {
                    export_sarif_v2_1_0(&findings).context("failed to export SARIF v2.1.0")?
                }
                OutputFormat::Json => export_experimental_json(&findings, elapsed_ms)
                    .context("failed to export experimental JSON")?,
            };

            println!("{rendered}");
        }
    }

    Ok(())
}
