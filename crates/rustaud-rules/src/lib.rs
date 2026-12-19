//! Declarative YAML rule loading and cross-layer contextual correlation engine.
//!
//! Rules from all three planes (`secrets`, `sast`, `iac`) share a unified YAML
//! schema carrying normative references (`CWE`, `ISO/IEC 27002:2022`,
//! `OWASP ASVS`, `MITRE ATT&CK`) and optional CVSS metadata.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use regex::Regex;
use rustaud_ast::{IacRule, SastRule};
use rustaud_core::{
    AnalysisLayer, AstScope, Correlator, CvssScore, Finding, NormativeMapping, Severity,
};
use rustaud_secrets::{SecretRule, SecretScanner, SecretScannerError};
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

    /// Failed to compile a secret rule regex or scanner automaton.
    #[error("failed to compile secret scanner: {0}")]
    SecretCompile(#[from] SecretScannerError),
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
        /// Default `tree-sitter` query expression.
        query: String,
        /// Optional per-language query overrides.
        #[serde(default)]
        language_queries: HashMap<String, String>,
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

/// Recursively loads all `.yml` / `.yaml` declarative rules under `dir`.
pub fn load_rules_from_dir(dir: &Path) -> Result<Vec<DeclarativeRule>, RuleError> {
    let mut rules = Vec::new();
    if !dir.exists() {
        return Ok(rules);
    }
    collect_rules_recursive(dir, &mut rules)?;
    rules.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(rules)
}

fn collect_rules_recursive(dir: &Path, out: &mut Vec<DeclarativeRule>) -> Result<(), RuleError> {
    let entries = std::fs::read_dir(dir).map_err(|source| RuleError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    for entry_res in entries {
        let entry = entry_res.map_err(|source| RuleError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path.is_dir() {
            collect_rules_recursive(&path, out)?;
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str())
            && matches!(ext, "yml" | "yaml")
        {
            out.push(load_rule_file(&path)?);
        }
    }
    Ok(())
}

/// Compiles all enabled secret rules from `rules` into a [`SecretScanner`].
pub fn build_secret_scanner(rules: &[DeclarativeRule]) -> Result<SecretScanner, RuleError> {
    let mut compiled = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if let RuleMatcher::Secret {
            prefixes,
            pattern,
            min_shannon_entropy,
            downgrade_in_scopes,
        } = &rule.matcher
        {
            let regex = Regex::new(pattern).map_err(|source| SecretScannerError::InvalidRegex {
                rule_id: rule.id.clone(),
                source,
            })?;
            compiled.push(SecretRule {
                id: rule.id.clone(),
                title: rule.name.clone(),
                description: rule.description.trim().to_owned(),
                severity: rule.severity,
                base_confidence: rule.base_confidence,
                prefixes: prefixes.clone(),
                pattern: regex,
                min_entropy: *min_shannon_entropy,
                downgrade_in_scopes: downgrade_in_scopes.clone(),
                normative: rule.normative.clone(),
                cvss: rule.cvss.clone(),
            });
        }
    }
    Ok(SecretScanner::new(compiled)?)
}

/// Extracts all enabled SAST rules from `rules` for compilation into `rustaud-ast`.
#[must_use]
pub fn build_sast_rules(rules: &[DeclarativeRule]) -> Vec<SastRule> {
    let mut compiled = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if let RuleMatcher::Sast {
            languages,
            query,
            language_queries,
        } = &rule.matcher
        {
            compiled.push(SastRule {
                id: rule.id.clone(),
                title: rule.name.clone(),
                description: rule.description.trim().to_owned(),
                severity: rule.severity,
                base_confidence: rule.base_confidence,
                languages: languages.clone(),
                query: query.clone(),
                language_queries: language_queries.clone(),
                normative: rule.normative.clone(),
                cvss: rule.cvss.clone(),
            });
        }
    }
    compiled
}

/// Extracts all enabled IaC rules from `rules` for compilation into `rustaud-ast`.
#[must_use]
pub fn build_iac_rules(rules: &[DeclarativeRule]) -> Vec<IacRule> {
    let mut compiled = Vec::new();
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        if let RuleMatcher::Iac {
            file_patterns,
            condition,
        } = &rule.matcher
        {
            compiled.push(IacRule {
                id: rule.id.clone(),
                title: rule.name.clone(),
                description: rule.description.trim().to_owned(),
                severity: rule.severity,
                base_confidence: rule.base_confidence,
                file_patterns: file_patterns.clone(),
                condition: condition.clone(),
                normative: rule.normative.clone(),
                cvss: rule.cvss.clone(),
            });
        }
    }
    compiled
}

/// Cross-layer correlation engine implementing multi-plane risk escalation.
///
/// - **Correlation A (Secrets + IaC):** Production-scope secret findings combined
///   with `IAC-001` or `IAC-002` escalate both findings and link their IDs.
/// - **Correlation B (SAST + IaC):** Production-scope command execution (`SAST-001`)
///   combined with root container execution (`IAC-001`) escalates both findings and
///   links their IDs.
///
/// Findings attenuated to `TestCode`, `MockOrFixture`, or `CommentOrDoc` never
/// trigger cross-layer correlations.
#[derive(Debug, Default)]
pub struct CrossLayerCorrelator;

impl CrossLayerCorrelator {
    /// Creates a new [`CrossLayerCorrelator`].
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

fn push_unique(target: &mut Vec<String>, id: &str) {
    if !target.iter().any(|existing| existing == id) {
        target.push(id.to_owned());
    }
}

impl Correlator for CrossLayerCorrelator {
    fn correlate(&self, findings: &mut [Finding]) {
        let iac_all_ids: Vec<(usize, String, String)> = findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.layer == AnalysisLayer::Iac && matches!(f.rule_id.as_str(), "IAC-001" | "IAC-002")
            })
            .map(|(idx, f)| (idx, f.id.clone(), f.rule_id.clone()))
            .collect();

        if iac_all_ids.is_empty() {
            return;
        }

        let prod_secret_ids: Vec<(usize, String)> = findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.layer == AnalysisLayer::Secrets && f.ast_context.scope == AstScope::ProductionCode
            })
            .map(|(idx, f)| (idx, f.id.clone()))
            .collect();

        let prod_sast_cmd_ids: Vec<(usize, String)> = findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                f.layer == AnalysisLayer::Sast
                    && f.rule_id == "SAST-001"
                    && f.ast_context.scope == AstScope::ProductionCode
            })
            .map(|(idx, f)| (idx, f.id.clone()))
            .collect();

        // Correlation A: Production Secrets + IaC (IAC-001 / IAC-002)
        if !prod_secret_ids.is_empty() {
            for &(sec_idx, ref sec_id) in &prod_secret_ids {
                findings[sec_idx].severity = findings[sec_idx].severity.escalate();
                for &(iac_idx, ref iac_id, _) in &iac_all_ids {
                    push_unique(&mut findings[sec_idx].correlated_with, iac_id);
                    push_unique(&mut findings[iac_idx].correlated_with, sec_id);
                }
            }
            for &(iac_idx, _, _) in &iac_all_ids {
                findings[iac_idx].severity = findings[iac_idx].severity.escalate();
            }
        }

        // Correlation B: Production SAST-001 + Root container (IAC-001)
        let root_iac_ids: Vec<(usize, String)> = iac_all_ids
            .iter()
            .filter(|(_, _, rule_id)| rule_id == "IAC-001")
            .map(|(idx, id, _)| (*idx, id.clone()))
            .collect();

        if !prod_sast_cmd_ids.is_empty() && !root_iac_ids.is_empty() {
            for &(sast_idx, ref sast_id) in &prod_sast_cmd_ids {
                findings[sast_idx].severity = findings[sast_idx].severity.escalate();
                for &(iac_idx, ref iac_id) in &root_iac_ids {
                    push_unique(&mut findings[sast_idx].correlated_with, iac_id);
                    push_unique(&mut findings[iac_idx].correlated_with, sast_id);
                }
            }
            for &(iac_idx, _) in &root_iac_ids {
                findings[iac_idx].severity = findings[iac_idx].severity.escalate();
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

        let rules = load_rules_from_dir(&rules_dir)?;
        assert_eq!(rules.len(), 6);
        for rule in &rules {
            assert!(rule.enabled);
            assert!(!rule.normative.cwe.is_empty());
            assert!(!rule.normative.iso_27002_2022.is_empty());
        }

        let scanner = build_secret_scanner(&rules)?;
        assert_eq!(scanner.rule_count(), 2);
        assert_eq!(build_sast_rules(&rules).len(), 2);
        assert_eq!(build_iac_rules(&rules).len(), 2);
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
        assert_eq!(findings[1].severity, Severity::High);
        assert_eq!(findings[1].correlated_with, vec!["SEC-001:app.py:1"]);
    }

    #[test]
    fn correlator_escalates_sast_001_with_iac_001_and_ignores_test_code() {
        let mut findings = vec![
            Finding {
                id: "SEC-001:test.py:2".to_owned(),
                rule_id: "SEC-001".to_owned(),
                title: "Test Key".to_owned(),
                description: "Synthetic test secret".to_owned(),
                layer: AnalysisLayer::Secrets,
                severity: Severity::Low,
                base_severity: Severity::High,
                confidence: Confidence::Low,
                confidence_score: 0.21,
                location: SourceLocation {
                    file_path: "test.py".to_owned(),
                    start_line: 2,
                    start_column: 1,
                    end_line: 2,
                    end_column: 20,
                    git_commit: None,
                },
                ast_context: AstContext::for_scope(AstScope::TestCode, "python"),
                normative: NormativeMapping::default(),
                cvss: None,
                correlated_with: Vec::new(),
                redacted_snippet: "AKIA****MPLE".to_owned(),
            },
            Finding {
                id: "SAST-001:runner.py:3".to_owned(),
                rule_id: "SAST-001".to_owned(),
                title: "Unsafe OS Command".to_owned(),
                description: "os.system".to_owned(),
                layer: AnalysisLayer::Sast,
                severity: Severity::High,
                base_severity: Severity::High,
                confidence: Confidence::High,
                confidence_score: 0.78,
                location: SourceLocation {
                    file_path: "runner.py".to_owned(),
                    start_line: 3,
                    start_column: 1,
                    end_line: 3,
                    end_column: 20,
                    git_commit: None,
                },
                ast_context: AstContext::for_scope(AstScope::ProductionCode, "python"),
                normative: NormativeMapping::default(),
                cvss: None,
                correlated_with: Vec::new(),
                redacted_snippet: "os.system(cmd)".to_owned(),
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
                    end_column: 16,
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

        // TestCode secret must remain Low and uncorrelated.
        assert_eq!(findings[0].severity, Severity::Low);
        assert!(findings[0].correlated_with.is_empty());

        // Correlation B escalates SAST-001 and IAC-001 and links their IDs.
        assert_eq!(findings[1].severity, Severity::Critical);
        assert_eq!(findings[1].correlated_with, vec!["IAC-001:Dockerfile:1"]);
        assert_eq!(findings[2].severity, Severity::High);
        assert_eq!(findings[2].correlated_with, vec!["SAST-001:runner.py:3"]);
    }
}
