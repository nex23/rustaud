//! Report exporters for `rustaud`: SARIF v2.1.0 and structured experimental JSON.

use rustaud_core::{Finding, Severity};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors raised while serializing findings to an output format.
#[derive(Debug, Error)]
pub enum ReportError {
    /// JSON serialization failed.
    #[error("failed to serialize report: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// Summary metrics embedded in experimental JSON reports for research evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExperimentalMetrics {
    /// Total number of findings emitted.
    pub total_findings: usize,
    /// Number of findings escalated by cross-layer correlation.
    pub correlated_findings: usize,
    /// Breakdown by severity level.
    pub by_severity: SeverityCounts,
    /// Scan wall-clock duration in milliseconds.
    pub scan_duration_ms: u64,
}

/// Counts of findings grouped by [`Severity`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Informational findings.
    pub info: usize,
    /// Low-severity findings.
    pub low: usize,
    /// Medium-severity findings.
    pub medium: usize,
    /// High-severity findings.
    pub high: usize,
    /// Critical-severity findings.
    pub critical: usize,
}

/// Structured JSON report designed for reproducible experimental analysis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExperimentalReport {
    /// Schema version of this experimental report format.
    pub schema_version: String,
    /// Tool version string.
    pub tool_version: String,
    /// Aggregate metrics computed across `findings`.
    pub metrics: ExperimentalMetrics,
    /// All unified findings.
    pub findings: Vec<Finding>,
}

/// Exports findings as a structured JSON report for experimental evaluation.
pub fn export_experimental_json(
    findings: &[Finding],
    scan_duration_ms: u64,
) -> Result<String, ReportError> {
    let mut by_severity = SeverityCounts::default();
    let mut correlated_findings = 0usize;

    for finding in findings {
        if !finding.correlated_with.is_empty() {
            correlated_findings += 1;
        }
        match finding.severity {
            Severity::Info => by_severity.info += 1,
            Severity::Low => by_severity.low += 1,
            Severity::Medium => by_severity.medium += 1,
            Severity::High => by_severity.high += 1,
            Severity::Critical => by_severity.critical += 1,
        }
    }

    let report = ExperimentalReport {
        schema_version: "1.0.0".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        metrics: ExperimentalMetrics {
            total_findings: findings.len(),
            correlated_findings,
            by_severity,
            scan_duration_ms,
        },
        findings: findings.to_vec(),
    };

    Ok(serde_json::to_string_pretty(&report)?)
}

/// Exports findings as a **SARIF v2.1.0** document compatible with CI/CD code scanning.
pub fn export_sarif_v2_1_0(findings: &[Finding]) -> Result<String, ReportError> {
    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let level = match f.severity {
                Severity::Critical | Severity::High => "error",
                Severity::Medium => "warning",
                Severity::Low | Severity::Info => "note",
            };
            serde_json::json!({
                "ruleId": f.rule_id,
                "level": level,
                "message": {
                    "text": format!("{} ({})", f.title, f.redacted_snippet)
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.location.file_path },
                        "region": {
                            "startLine": f.location.start_line,
                            "startColumn": f.location.start_column,
                            "endLine": f.location.end_line,
                            "endColumn": f.location.end_column
                        }
                    }
                }],
                "properties": {
                    "layer": f.layer,
                    "confidenceScore": f.confidence_score,
                    "astScope": f.ast_context.scope,
                    "normative": f.normative,
                    "cvss": f.cvss,
                    "correlatedWith": f.correlated_with
                }
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rustaud",
                    "version": env!("CARGO_PKG_VERSION")
                }
            },
            "results": results
        }]
    });

    Ok(serde_json::to_string_pretty(&sarif)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_export_produces_valid_v2_1_0_envelope() -> Result<(), Box<dyn std::error::Error>> {
        let output = export_sarif_v2_1_0(&[])?;
        let parsed: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(parsed["version"], "2.1.0");
        assert_eq!(parsed["runs"][0]["tool"]["driver"]["name"], "rustaud");
        Ok(())
    }

    #[test]
    fn experimental_json_export_tracks_metrics() -> Result<(), Box<dyn std::error::Error>> {
        let output = export_experimental_json(&[], 42)?;
        let parsed: ExperimentalReport = serde_json::from_str(&output)?;
        assert_eq!(parsed.metrics.total_findings, 0);
        assert_eq!(parsed.metrics.scan_duration_ms, 42);
        Ok(())
    }
}
