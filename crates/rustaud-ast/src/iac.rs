//! Infrastructure-as-Code (IaC) analyzers for `Dockerfile` and `YAML` manifests.

use std::sync::Arc;

use rustaud_core::{
    AnalysisLayer, AstContext, AstScope, Confidence, CvssScore, Finding, NormativeMapping,
    Severity, SourceFile, SourceLocation,
};

use crate::{AstAnalyzer, LanguageId};

/// Declarative IaC rule definition executed by [`DockerfileAnalyzer`] or [`YamlIacAnalyzer`].
#[derive(Debug, Clone)]
pub struct IacRule {
    /// Unique rule identifier (e.g., `IAC-001`, `IAC-002`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Risk description.
    pub description: String,
    /// Base severity prior to cross-layer correlation.
    pub severity: Severity,
    /// Base confidence (`0.0..=1.0`).
    pub base_confidence: f32,
    /// Filename glob-like patterns targeted by the rule.
    pub file_patterns: Vec<String>,
    /// Condition identifier evaluated by the analyzer (e.g., `missing_non_root_user`).
    pub condition: String,
    /// Normative mappings (`CWE`, `ISO/IEC 27002:2022`, `OWASP ASVS`, `MITRE ATT&CK`).
    pub normative: NormativeMapping,
    /// Optional CVSS metadata.
    pub cvss: Option<CvssScore>,
}

/// Analyzer auditing `Dockerfile` instructions (e.g., `IAC-001` non-root `USER`).
pub struct DockerfileAnalyzer {
    language_id: LanguageId,
    rules: Arc<[IacRule]>,
}

impl DockerfileAnalyzer {
    /// Creates a new [`DockerfileAnalyzer`] with matching IaC rules.
    #[must_use]
    pub fn new(rules: &[IacRule]) -> Self {
        let filtered: Vec<IacRule> = rules
            .iter()
            .filter(|r| r.condition == "missing_non_root_user")
            .cloned()
            .collect();
        Self {
            language_id: LanguageId::new("dockerfile"),
            rules: Arc::from(filtered),
        }
    }
}

impl AstAnalyzer for DockerfileAnalyzer {
    fn language(&self) -> &LanguageId {
        &self.language_id
    }

    fn classify_scope(&self, _source: &SourceFile, _line: usize) -> AstContext {
        AstContext::for_scope(AstScope::Infrastructure, "dockerfile")
    }

    fn analyze(&self, source: &SourceFile) -> Vec<Finding> {
        if self.rules.is_empty() {
            return Vec::new();
        }

        let mut last_from_line: Option<(usize, String)> = None;
        let mut last_user_in_stage: Option<(usize, String, String)> = None;

        for (idx, raw_line) in source.as_str().lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = trimmed.split_whitespace();
            let Some(instr) = parts.next() else {
                continue;
            };
            if instr.eq_ignore_ascii_case("FROM") {
                last_from_line = Some((idx + 1, trimmed.to_owned()));
                last_user_in_stage = None;
            } else if instr.eq_ignore_ascii_case("USER")
                && let Some(user_spec) = parts.next()
            {
                last_user_in_stage = Some((idx + 1, user_spec.to_owned(), trimmed.to_owned()));
            }
        }

        // Only evaluate files that actually contain a Dockerfile FROM stage.
        let Some((from_line, from_snippet)) = last_from_line else {
            return Vec::new();
        };

        let (violation_line, snippet) = match last_user_in_stage {
            Some((user_line, user_spec, raw)) if is_root_user_spec(&user_spec) => (user_line, raw),
            Some(_) => return Vec::new(),
            None => (from_line, from_snippet),
        };

        let mut findings = Vec::new();
        for rule in self.rules.iter() {
            let id = format!("{}:{}:{}", rule.id, source.path, violation_line);
            findings.push(Finding {
                id,
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                description: rule.description.clone(),
                layer: AnalysisLayer::Iac,
                severity: rule.severity,
                base_severity: rule.severity,
                confidence: Confidence::from_score(rule.base_confidence),
                confidence_score: rule.base_confidence,
                location: SourceLocation {
                    file_path: source.path.to_string(),
                    start_line: violation_line,
                    start_column: 1,
                    end_line: violation_line,
                    end_column: snippet.len().max(1) + 1,
                    git_commit: source.git_commit.as_ref().map(ToString::to_string),
                },
                ast_context: AstContext::for_scope(AstScope::Infrastructure, "dockerfile"),
                normative: rule.normative.clone(),
                cvss: rule.cvss.clone(),
                correlated_with: Vec::new(),
                redacted_snippet: snippet.chars().take(120).collect(),
            });
        }
        findings
    }
}

/// Analyzer auditing Kubernetes and CI `YAML` manifests (e.g., `IAC-002`).
pub struct YamlIacAnalyzer {
    language_id: LanguageId,
    rules: Arc<[IacRule]>,
}

impl YamlIacAnalyzer {
    /// Creates a new [`YamlIacAnalyzer`] with matching IaC rules.
    #[must_use]
    pub fn new(rules: &[IacRule]) -> Self {
        let filtered: Vec<IacRule> = rules
            .iter()
            .filter(|r| r.condition == "privileged_container")
            .cloned()
            .collect();
        Self {
            language_id: LanguageId::new("yaml"),
            rules: Arc::from(filtered),
        }
    }
}

impl AstAnalyzer for YamlIacAnalyzer {
    fn language(&self) -> &LanguageId {
        &self.language_id
    }

    fn classify_scope(&self, _source: &SourceFile, _line: usize) -> AstContext {
        AstContext::for_scope(AstScope::Infrastructure, "yaml")
    }

    fn analyze(&self, source: &SourceFile) -> Vec<Finding> {
        if self.rules.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for (idx, raw_line) in source.as_str().lines().enumerate() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !is_privileged_true_line(trimmed) {
                continue;
            }

            let line_number = idx + 1;
            let start_col = raw_line.len().saturating_sub(trimmed.len()) + 1;

            for rule in self.rules.iter() {
                let id = format!("{}:{}:{}", rule.id, source.path, line_number);
                findings.push(Finding {
                    id,
                    rule_id: rule.id.clone(),
                    title: rule.title.clone(),
                    description: rule.description.clone(),
                    layer: AnalysisLayer::Iac,
                    severity: rule.severity,
                    base_severity: rule.severity,
                    confidence: Confidence::from_score(rule.base_confidence),
                    confidence_score: rule.base_confidence,
                    location: SourceLocation {
                        file_path: source.path.to_string(),
                        start_line: line_number,
                        start_column: start_col,
                        end_line: line_number,
                        end_column: raw_line.len().max(1) + 1,
                        git_commit: source.git_commit.as_ref().map(ToString::to_string),
                    },
                    ast_context: AstContext::for_scope(AstScope::Infrastructure, "yaml"),
                    normative: rule.normative.clone(),
                    cvss: rule.cvss.clone(),
                    correlated_with: Vec::new(),
                    redacted_snippet: trimmed.chars().take(120).collect(),
                });
            }
        }
        findings
    }
}

fn is_root_user_spec(spec: &str) -> bool {
    let user_part = spec.split(':').next().unwrap_or(spec);
    user_part.eq_ignore_ascii_case("root") || user_part == "0"
}

fn is_privileged_true_line(trimmed: &str) -> bool {
    let without_list_prefix = trimmed.strip_prefix("- ").map(str::trim).unwrap_or(trimmed);
    let Some((key, value)) = without_list_prefix.split_once(':') else {
        return false;
    };
    if !key.trim().eq_ignore_ascii_case("privileged") {
        return false;
    }
    let val_no_comment = value.split('#').next().unwrap_or(value).trim();
    val_no_comment.eq_ignore_ascii_case("true")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iac_001() -> IacRule {
        IacRule {
            id: "IAC-001".to_owned(),
            title: "Dockerfile Missing Non-Root USER Directive".to_owned(),
            description: "Container runs as root".to_owned(),
            severity: Severity::Medium,
            base_confidence: 0.9,
            file_patterns: vec!["Dockerfile".to_owned()],
            condition: "missing_non_root_user".to_owned(),
            normative: NormativeMapping {
                cwe: vec!["CWE-250".to_owned()],
                iso_27002_2022: vec!["A.8.9".to_owned()],
                owasp_asvs: vec!["V14.1.1".to_owned()],
                mitre_attack: vec!["T1611".to_owned()],
            },
            cvss: None,
        }
    }

    fn iac_002() -> IacRule {
        IacRule {
            id: "IAC-002".to_owned(),
            title: "Kubernetes Privileged Container".to_owned(),
            description: "Privileged container enabled".to_owned(),
            severity: Severity::High,
            base_confidence: 0.92,
            file_patterns: vec!["*.yaml".to_owned()],
            condition: "privileged_container".to_owned(),
            normative: NormativeMapping {
                cwe: vec!["CWE-250".to_owned()],
                iso_27002_2022: vec!["A.8.9".to_owned()],
                owasp_asvs: vec!["V14.1.1".to_owned()],
                mitre_attack: vec!["T1611".to_owned()],
            },
            cvss: None,
        }
    }

    #[test]
    fn dockerfile_detects_missing_and_root_user_and_allows_non_root() {
        let analyzer = DockerfileAnalyzer::new(&[iac_001()]);

        let missing =
            SourceFile::from_working_tree("Dockerfile", "FROM alpine:3.20\nCMD [\"sh\"]\n");
        assert_eq!(analyzer.analyze(&missing).len(), 1);

        let explicit_root =
            SourceFile::from_working_tree("Dockerfile", "FROM alpine:3.20\nUSER root\n");
        let root_findings = analyzer.analyze(&explicit_root);
        assert_eq!(root_findings.len(), 1);
        assert_eq!(root_findings[0].location.start_line, 2);

        let numeric_root =
            SourceFile::from_working_tree("Dockerfile", "FROM alpine:3.20\nUSER 0:0\n");
        assert_eq!(analyzer.analyze(&numeric_root).len(), 1);

        let safe = SourceFile::from_working_tree("Dockerfile", "FROM alpine:3.20\nUSER appuser\n");
        assert!(analyzer.analyze(&safe).is_empty());
    }

    #[test]
    fn yaml_detects_privileged_true_and_ignores_comments_and_false() {
        let analyzer = YamlIacAnalyzer::new(&[iac_002()]);
        let manifest = SourceFile::from_working_tree(
            "k8s/deploy.yaml",
            r#"apiVersion: v1
kind: Pod
spec:
  containers:
    - name: api
      securityContext:
        # privileged: true
        privileged: false
    - name: debug
      securityContext:
        privileged: true
"#,
        );

        let findings = analyzer.analyze(&manifest);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "IAC-002");
        assert_eq!(findings[0].location.start_line, 11);
        assert_eq!(findings[0].layer, AnalysisLayer::Iac);
    }
}
