//! Declarative YAML rule loading and cross-layer contextual correlation engine.
//!
//! Rules from all three planes (`secrets`, `sast`, `iac`) share a unified YAML
//! schema carrying normative references (`CWE`, `ISO/IEC 27002:2022`,
//! `OWASP ASVS`, `MITRE ATT&CK`) and optional CVSS metadata.

use std::path::{Path, PathBuf};

use rustaud_core::{
    AnalysisLayer, AstScope, Correlator, CvssScore, Finding, NormativeMapping, Severity,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors raised while loading or validating declarative YAML rules.
#[derive(Debug, Error)]
pub enum RuleError {
    /// Failed to read a rule file from disk.
    #[error("failed to read rule file `{path}`: {source}")]
    Io {
        /// Rule file path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to deserialize YAML into a [`DeclarativeRule`].
    #[error("failed to parse YAML rule `{path}`: {source}")]
    YamlParse {
        /// Rule file path.
        path: PathBuf,
        /// Underlying YAML deserialization error.
        #[source]
        source: serde_yaml::Error,
    },
}

/// Plane-specific rule matcher configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleMatcher {
    /// Lexical + entropy secret matcher.
    Secret {
        /// Prefixes pre-filtered via `aho-corasick`.
        prefixes: Vec<String>,
        /// Regex pattern validating candidate credentials.
        pattern: String,
        /// Minimum Shannon entropy required to trigger.
        min_shannon_entropy: f32,
        /// AST scopes in which confidence is downgraded.
        #[serde(default)]
        downgrade_in_scopes: Vec<AstScope>,
    },
    /// Structural AST query matcher for SAST rules.
    Sast {
        /// Target languages for the query.
        languages: Vec<String>,
        /// `tree-sitter` query expression.
        query: String,
    },
    /// Infrastructure-as-Code matcher for `Dockerfile` / `YAML`.
    Iac {
        /// Glob-like filename patterns.
        file_patterns: Vec<String>,
        /// Condition identifier evaluated by the IaC auditor.
        condition: String,
    },
}

/// Declarative YAML security rule loaded from `rules/`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeRule {
    /// Unique rule identifier (e.g., `SEC-001`, `SAST-001`, `IAC-001`).
    pub id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Detailed technical description.
    pub description: String,
    /// Target analysis layer.
    pub layer: AnalysisLayer,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// Base severity prior to correlation.
    pub severity: Severity,
    /// Base confidence (`0.0..=1.0`).
    pub base_confidence: f32,
    /// Layer-specific matcher specification.
    pub matcher: RuleMatcher,
    /// Normative mappings (`CWE`, `ISO/IEC 27002:2022`, `OWASP ASVS`, `MITRE ATT&CK`).
    #[serde(default)]
    pub normative: NormativeMapping,
    /// Optional CVSS score (`"3.1"` default or `"4.0"`).
    #[serde(default)]
    pub cvss: Option<CvssScore>,
    /// Free-form classification tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Parses a single [`DeclarativeRule`] from a YAML string.
pub fn parse_rule_yaml(yaml: &str, source_label: &Path) -> Result<DeclarativeRule, RuleError> {
    serde_yaml::from_str(yaml).map_err(|source| RuleError::YamlParse {
        path: source_label.to_path_buf(),
        source,
    })
}

/// Loads a [`DeclarativeRule`] from a YAML file on disk.
pub fn load_rule_file(path: &Path) -> Result<DeclarativeRule, RuleError> {
    let content = std::fs::read_to_string(path).map_err(|source| RuleError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_rule_yaml(&content, path)
}

/// Baseline cross-layer correlation engine.
///
/// Escalates production-scope secret findings when the same repository also
/// contains IaC findings (e.g., containers running as `root`).
#[derive(Debug, Default)]
pub struct CrossLayerCorrelator;

impl CrossLayerCorrelator {
    /// Creates a new [`CrossLayerCorrelator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Correlator for CrossLayerCorrelator {
    fn correlate(&self, findings: &mut [Finding]) {
        let iac_ids: Vec<String> = findings
            .iter()
            .filter(|f| f.layer == AnalysisLayer::Iac)
            .map(|f| f.id.clone())
            .collect();

        if iac_ids.is_empty() {
            return;
        }

        for finding in findings.iter_mut() {
            if finding.layer == AnalysisLayer::Secrets
                && finding.ast_context.scope == AstScope::ProductionCode
            {
                finding.severity = finding.severity.escalate();
                finding.correlated_with.extend(iac_ids.iter().cloned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use rustaud_core::{AstContext, Confidence, SourceLocation};

    use super::*;

    #[test]
    fn parses_all_example_yaml_rules() -> Result<(), Box<dyn std::error::Error>> {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let rules_dir = manifest_dir
            .parent()
            .and_then(Path::parent)
            .ok_or("missing workspace root")?
            .join("rules");

        let paths = [
            rules_dir.join("secrets/SEC-001-aws-access-key.yml"),
            rules_dir.join("sast/SAST-001-unsafe-command-exec.yml"),
            rules_dir.join("iac/IAC-001-dockerfile-root-user.yml"),
        ];

        for path in paths {
            let rule = load_rule_file(&path)?;
            assert!(rule.enabled);
            assert!(!rule.normative.cwe.is_empty());
            assert!(!rule.normative.iso_27002_2022.is_empty());
        }
        Ok(())
    }

    #[test]
    fn correlator_escalates_production_secret_with_iac_risk() {
        let mut findings = vec![
            Finding {
                id: "SEC-001:app.py:1".to_owned(),
                rule_id: "SEC-001".to_owned(),
                title: "AWS Key".to_owned(),
                description: "Secret".to_owned(),
                layer: AnalysisLayer::Secrets,
                severity: Severity::High,
                base_severity: Severity::High,
                confidence: Confidence::High,
                confidence_score: 0.9,
                location: SourceLocation {
                    file_path: "app.py".to_owned(),
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 20,
                    git_commit: None,
                },
                ast_context: AstContext::for_scope(AstScope::ProductionCode, "python"),
                normative: NormativeMapping::default(),
                cvss: None,
                correlated_with: Vec::new(),
                redacted_snippet: "AKIA****MPLE".to_owned(),
            },
            Finding {
                id: "IAC-001:Dockerfile:1".to_owned(),
                rule_id: "IAC-001".to_owned(),
                title: "Root container".to_owned(),
                description: "Missing USER".to_owned(),
                layer: AnalysisLayer::Iac,
                severity: Severity::Medium,
                base_severity: Severity::Medium,
                confidence: Confidence::High,
                confidence_score: 0.9,
                location: SourceLocation {
                    file_path: "Dockerfile".to_owned(),
                    start_line: 1,
                    start_column: 1,
                    end_line: 1,
                    end_column: 10,
                    git_commit: None,
                },
                ast_context: AstContext::for_scope(AstScope::Infrastructure, "dockerfile"),
                normative: NormativeMapping::default(),
                cvss: None,
                correlated_with: Vec::new(),
                redacted_snippet: "FROM alpine:3.20".to_owned(),
            },
        ];

        CrossLayerCorrelator::new().correlate(&mut findings);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].correlated_with, vec!["IAC-001:Dockerfile:1"]);
    }
}
