//! Command-line entrypoint for `rustaud`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use rayon::prelude::*;
use rustaud_ast::LanguageRegistry;
use rustaud_core::{Correlator, Finding, Scanner, Severity};
use rustaud_ingest::{IngestConfig, ingest_artifacts};
use rustaud_report::{export_experimental_json, export_sarif_v2_1_0};
use rustaud_rules::{
    CrossLayerCorrelator, build_iac_rules, build_sast_rules, build_secret_scanner,
    load_rules_from_dir,
};

/// Supported output formats for scan results.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    /// Human-readable console output.
    Text,
    /// Structured JSON for experimental metrics.
    Json,
    /// SARIF v2.1.0 for CI/CD integration.
    Sarif,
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
        /// Directory containing declarative YAML rules.
        #[arg(long, default_value = "rules")]
        rules: PathBuf,
        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Scan only the working tree, skipping Git commit history.
        #[arg(long, default_value_t = false)]
        no_git: bool,
        /// Optional maximum number of Git commits to inspect.
        #[arg(long)]
        max_commits: Option<usize>,
    },
}

fn format_text_report(findings: &[Finding], artifact_count: usize, elapsed_ms: u64) -> String {
    if findings.is_empty() {
        return format!(
            "rustaud: 0 findings across {artifact_count} artifact(s) ({elapsed_ms} ms)."
        );
    }

    let mut out = format!(
        "rustaud: {} finding(s) across {artifact_count} artifact(s) ({elapsed_ms} ms):\n",
        findings.len()
    );
    for finding in findings {
        let commit_suffix = finding
            .location
            .git_commit
            .as_deref()
            .map(|sha| format!(" @ {}", &sha[..sha.len().min(8)]))
            .unwrap_or_default();
        let corr_suffix = if finding.correlated_with.is_empty() {
            String::new()
        } else {
            format!("  correlated=[{}]", finding.correlated_with.join(", "))
        };
        out.push_str(&format!(
            "  [{:?}] {} ({}) {}:{}:{}{}  scope={:?}  confidence={:.2}{}  snippet={}\n",
            finding.severity,
            finding.rule_id,
            finding.title,
            finding.location.file_path,
            finding.location.start_line,
            finding.location.start_column,
            commit_suffix,
            finding.ast_context.scope,
            finding.confidence_score,
            corr_suffix,
            finding.redacted_snippet,
        ));
    }
    out
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.command {
        Commands::Scan {
            path,
            rules,
            format,
            no_git,
            max_commits,
        } => {
            let started = Instant::now();
            let mut config = IngestConfig::new(path);
            config.scan_git_history = !no_git;
            config.max_commits = max_commits;

            let artifacts =
                ingest_artifacts(&config).context("failed to ingest repository artifacts")?;

            let rule_defs = if rules.exists() {
                load_rules_from_dir(&rules)
                    .with_context(|| format!("failed to load rules from `{}`", rules.display()))?
            } else {
                load_rules_from_dir(Path::new("rules")).context("failed to load default rules")?
            };
            let secret_scanner =
                build_secret_scanner(&rule_defs).context("failed to compile secret scanner")?;
            let sast_rules = build_sast_rules(&rule_defs);
            let iac_rules = build_iac_rules(&rule_defs);
            let registry = LanguageRegistry::with_rules(&sast_rules, &iac_rules);

            let mut findings: Vec<Finding> = artifacts
                .par_iter()
                .flat_map(|artifact| {
                    let mut local = secret_scanner.scan(artifact, &registry);
                    local.extend(registry.analyze_source(artifact));
                    local
                })
                .collect();

            CrossLayerCorrelator::new().correlate(&mut findings);
            let elapsed_ms = started.elapsed().as_millis() as u64;

            let rendered = match format {
                OutputFormat::Text => format_text_report(&findings, artifacts.len(), elapsed_ms),
                OutputFormat::Sarif => {
                    export_sarif_v2_1_0(&findings).context("failed to export SARIF v2.1.0")?
                }
                OutputFormat::Json => export_experimental_json(&findings, elapsed_ms)
                    .context("failed to export experimental JSON")?,
            };

            println!("{rendered}");

            let has_high_or_critical = findings.iter().any(|f| f.severity >= Severity::High);
            if has_high_or_critical {
                return Ok(ExitCode::from(1));
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}
