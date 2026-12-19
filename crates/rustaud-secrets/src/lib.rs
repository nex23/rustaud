//! Secret detection plane combining `aho-corasick`, `regex`, and Shannon entropy.
//!
//! Confidence scores are dynamically attenuated using [`AstContext`] provided by
//! `rustaud-ast` to reduce false positives in tests, mocks, and comments.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use regex::{Regex, RegexSet};
use rustaud_core::{
    AnalysisLayer, AstContext, AstScope, Confidence, ContextProvider, CvssScore, Finding,
    NormativeMapping, Scanner, Severity, SourceFile, SourceLocation, redact_secret,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Errors raised while compiling secret detection patterns.
#[derive(Debug, Error)]
pub enum SecretScannerError {
    /// Failed to compile the Aho-Corasick prefix automaton.
    #[error("failed to build prefix automaton: {0}")]
    AutomatonBuild(#[from] aho_corasick::BuildError),

    /// Failed to compile a rule regular expression or [`RegexSet`].
    #[error("failed to compile regex for rule `{rule_id}`: {source}")]
    InvalidRegex {
        /// Identifier of the failing rule.
        rule_id: String,
        /// Underlying regex compilation error.
        #[source]
        source: regex::Error,
    },
}

/// Compiled secret detection rule shared immutably via `Arc`.
#[derive(Debug, Clone)]
pub struct SecretRule {
    /// Rule identifier (e.g., `SEC-001`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Risk description.
    pub description: String,
    /// Base severity before contextual adjustment or correlation.
    pub severity: Severity,
    /// Base confidence (`0.0..=1.0`).
    pub base_confidence: f32,
    /// Fast lexical prefixes pre-filtered via `aho-corasick`.
    pub prefixes: Vec<String>,
    /// Compiled regex validating candidate tokens.
    pub pattern: Regex,
    /// Minimum Shannon entropy (bits/char) required to emit a finding.
    pub min_entropy: f32,
    /// AST scopes in which confidence is attenuated.
    pub downgrade_in_scopes: Vec<AstScope>,
    /// Normative mappings attached to emitted findings.
    pub normative: NormativeMapping,
    /// Optional CVSS metadata attached to emitted findings.
    pub cvss: Option<CvssScore>,
}

/// Stateless, thread-safe secret scanner operating over `&SourceFile`.
#[derive(Debug, Clone)]
pub struct SecretScanner {
    rules: Arc<[SecretRule]>,
    prefilter: Arc<AhoCorasick>,
    regex_set: Arc<RegexSet>,
}

impl SecretScanner {
    /// Compiles a [`SecretScanner`] from a list of [`SecretRule`] definitions.
    pub fn new(rules: Vec<SecretRule>) -> Result<Self, SecretScannerError> {
        let prefixes: Vec<&str> = rules
            .iter()
            .flat_map(|rule| rule.prefixes.iter().map(String::as_str))
            .collect();
        let prefilter = AhoCorasick::new(prefixes)?;

        let pattern_strings: Vec<&str> = rules.iter().map(|r| r.pattern.as_str()).collect();
        let regex_set =
            RegexSet::new(pattern_strings).map_err(|source| SecretScannerError::InvalidRegex {
                rule_id: "<regex_set>".to_owned(),
                source,
            })?;

        Ok(Self {
            rules: Arc::from(rules),
            prefilter: Arc::new(prefilter),
            regex_set: Arc::new(regex_set),
        })
    }

    /// Returns the number of compiled rules.
    #[must_use]
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

impl Scanner for SecretScanner {
    fn scan(&self, source: &SourceFile, context: &dyn ContextProvider) -> Vec<Finding> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        // Only apply the prefix prefilter when every rule has at least one prefix.
        let all_have_prefixes = self.rules.iter().all(|r| !r.prefixes.is_empty());
        if all_have_prefixes && !self.prefilter.is_match(source.as_str()) {
            return Vec::new();
        }

        let matching_rules: Vec<usize> = self
            .regex_set
            .matches(source.as_str())
            .into_iter()
            .collect();
        if matching_rules.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for (line_idx, line) in source.as_str().lines().enumerate() {
            let line_number = line_idx + 1;
            let ast_context = context.context_at(source, line_number);

            for &rule_idx in &matching_rules {
                let rule = &self.rules[rule_idx];
                for matched in rule.pattern.find_iter(line) {
                    let candidate = matched.as_str();
                    if shannon_entropy(candidate) < rule.min_entropy {
                        continue;
                    }

                    let in_downgraded_scope = rule.downgrade_in_scopes.contains(&ast_context.scope)
                        || (rule.downgrade_in_scopes.is_empty()
                            && matches!(
                                ast_context.scope,
                                AstScope::TestCode
                                    | AstScope::MockOrFixture
                                    | AstScope::CommentOrDoc
                            ));
                    let modifier = if in_downgraded_scope {
                        ast_context.confidence_modifier
                    } else {
                        1.0
                    };
                    let effective_severity = if in_downgraded_scope {
                        match ast_context.scope {
                            AstScope::TestCode | AstScope::MockOrFixture => {
                                rule.severity.downgrade().downgrade()
                            }
                            AstScope::CommentOrDoc => rule.severity.downgrade(),
                            AstScope::ProductionCode
                            | AstScope::Infrastructure
                            | AstScope::Unknown => rule.severity,
                        }
                    } else {
                        rule.severity
                    };
                    let adjusted_confidence = (rule.base_confidence * modifier).clamp(0.0, 1.0);
                    let start_column = matched.start() + 1;
                    let end_column = matched.end() + 1;
                    let id = compute_finding_id(
                        &rule.id,
                        &source.path,
                        line_number,
                        start_column,
                        source.git_commit.as_deref(),
                        candidate,
                    );

                    findings.push(Finding {
                        id,
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        layer: AnalysisLayer::Secrets,
                        severity: effective_severity,
                        base_severity: rule.severity,
                        confidence: Confidence::from_score(adjusted_confidence),
                        confidence_score: adjusted_confidence,
                        location: SourceLocation {
                            file_path: source.path.to_string(),
                            start_line: line_number,
                            start_column,
                            end_line: line_number,
                            end_column,
                            git_commit: source.git_commit.as_ref().map(ToString::to_string),
                        },
                        ast_context: AstContext {
                            scope: ast_context.scope,
                            language: ast_context.language.clone(),
                            enclosing_symbol: ast_context.enclosing_symbol.clone(),
                            confidence_modifier: modifier,
                        },
                        normative: rule.normative.clone(),
                        cvss: rule.cvss.clone(),
                        correlated_with: Vec::new(),
                        redacted_snippet: redact_secret(candidate).into_owned(),
                    });
                }
            }
        }
        findings
    }
}

/// Computes a deterministic SHA-256 identifier without exposing the raw secret.
#[must_use]
pub fn compute_finding_id(
    rule_id: &str,
    file_path: &str,
    start_line: usize,
    start_column: usize,
    git_commit: Option<&str>,
    candidate: &str,
) -> String {
    let mut candidate_hasher = Sha256::new();
    candidate_hasher.update(candidate.as_bytes());
    let candidate_digest = candidate_hasher.finalize();

    let mut id_hasher = Sha256::new();
    id_hasher.update(rule_id.as_bytes());
    id_hasher.update(b"|");
    id_hasher.update(file_path.as_bytes());
    id_hasher.update(b"|");
    id_hasher.update(start_line.to_string().as_bytes());
    id_hasher.update(b"|");
    id_hasher.update(start_column.to_string().as_bytes());
    id_hasher.update(b"|");
    id_hasher.update(git_commit.unwrap_or("").as_bytes());
    id_hasher.update(b"|");
    id_hasher.update(candidate_digest);
    let digest = id_hasher.finalize();

    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Computes the Shannon entropy (bits per Unicode scalar value) of `input`.
#[must_use]
pub fn shannon_entropy(input: &str) -> f32 {
    if input.is_empty() {
        return 0.0;
    }

    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in input.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }

    let total_f = total as f32;
    counts
        .into_values()
        .map(|count| {
            let p = count as f32 / total_f;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedContext(AstScope);

    impl ContextProvider for FixedContext {
        fn context_at(&self, _source: &SourceFile, _line: usize) -> AstContext {
            AstContext::for_scope(self.0, "rust")
        }
    }

    fn aws_test_rule() -> Result<SecretRule, Box<dyn std::error::Error>> {
        Ok(SecretRule {
            id: "SEC-001".to_owned(),
            title: "AWS Access Key ID".to_owned(),
            description: "Synthetic test rule".to_owned(),
            severity: Severity::High,
            base_confidence: 0.85,
            prefixes: vec!["AKIA".to_owned(), "ASIA".to_owned()],
            pattern: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")?,
            min_entropy: 3.5,
            downgrade_in_scopes: vec![
                AstScope::TestCode,
                AstScope::MockOrFixture,
                AstScope::CommentOrDoc,
            ],
            normative: NormativeMapping::default(),
            cvss: None,
        })
    }

    #[test]
    fn shannon_entropy_distinguishes_uniform_vs_random_strings() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("AAAAAAAAAAAAAAAAAAAA"), 0.0);
        assert!(shannon_entropy("AKIAIOSFODNN7EXAMPLE") > 3.5);
    }

    #[test]
    fn true_positive_detected_and_redacted_without_leaking_secret()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = SecretScanner::new(vec![aws_test_rule()?])?;
        let synthetic_key = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
        let source = SourceFile::from_working_tree(
            "src/config.rs",
            format!("const KEY: &str = \"{synthetic_key}\";"),
        );

        let findings = scanner.scan(&source, &FixedContext(AstScope::ProductionCode));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SEC-001");
        assert_eq!(findings[0].confidence, Confidence::High);
        assert!(!findings[0].redacted_snippet.contains(&synthetic_key));
        assert!(!findings[0].id.contains(&synthetic_key));
        assert_eq!(findings[0].redacted_snippet, "AKIA****MPLE");
        Ok(())
    }

    #[test]
    fn low_entropy_candidate_is_ignored() -> Result<(), Box<dyn std::error::Error>> {
        let scanner = SecretScanner::new(vec![aws_test_rule()?])?;
        let low_entropy_key = ["AKIA", "AAAAAAAAAAAAAAAA"].concat();
        let source = SourceFile::from_working_tree(
            "src/config.rs",
            format!("const KEY: &str = \"{low_entropy_key}\";"),
        );

        let findings = scanner.scan(&source, &FixedContext(AstScope::ProductionCode));
        assert!(findings.is_empty());
        Ok(())
    }

    #[test]
    fn ast_context_attenuates_secret_confidence_in_tests_and_comments()
    -> Result<(), Box<dyn std::error::Error>> {
        let scanner = SecretScanner::new(vec![aws_test_rule()?])?;
        let synthetic_key = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
        let source = SourceFile::from_working_tree(
            "src/test.rs",
            format!("const KEY: &str = \"{synthetic_key}\";"),
        );

        let prod = scanner.scan(&source, &FixedContext(AstScope::ProductionCode));
        let test = scanner.scan(&source, &FixedContext(AstScope::TestCode));
        let comment = scanner.scan(&source, &FixedContext(AstScope::CommentOrDoc));

        assert_eq!(prod.len(), 1);
        assert_eq!(test.len(), 1);
        assert_eq!(comment.len(), 1);
        assert!(test[0].confidence_score < prod[0].confidence_score);
        assert!(comment[0].confidence_score < prod[0].confidence_score);
        assert_eq!(test[0].confidence, Confidence::Low);
        Ok(())
    }

    #[test]
    fn finding_id_is_deterministic() {
        let id1 = compute_finding_id("SEC-001", "a.rs", 1, 1, None, "AKIAIOSFODNN7EXAMPLE");
        let id2 = compute_finding_id("SEC-001", "a.rs", 1, 1, None, "AKIAIOSFODNN7EXAMPLE");
        let id3 = compute_finding_id("SEC-001", "a.rs", 2, 1, None, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
    }

    #[test]
    fn sec_002_detects_synthetic_github_pat_and_redacts_safely()
    -> Result<(), Box<dyn std::error::Error>> {
        let rule = SecretRule {
            id: "SEC-002".to_owned(),
            title: "GitHub Personal Access Token".to_owned(),
            description: "Synthetic PAT test rule".to_owned(),
            severity: Severity::High,
            base_confidence: 0.90,
            prefixes: vec!["ghp_".to_owned(), "github_pat_".to_owned()],
            pattern: Regex::new(r"\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,})\b")?,
            min_entropy: 3.5,
            downgrade_in_scopes: vec![
                AstScope::TestCode,
                AstScope::MockOrFixture,
                AstScope::CommentOrDoc,
            ],
            normative: NormativeMapping::default(),
            cvss: None,
        };
        let scanner = SecretScanner::new(vec![rule])?;
        // Constructed dynamically so no literal PAT-like token exists in source.
        let synthetic_pat = ["ghp_", "0123456789", "abcdefghij", "KLMNOPQRST", "uvwxyz"].concat();
        let source = SourceFile::from_working_tree(
            "src/client.rs",
            format!("let token = \"{synthetic_pat}\";"),
        );

        let prod = scanner.scan(&source, &FixedContext(AstScope::ProductionCode));
        assert_eq!(prod.len(), 1);
        assert_eq!(prod[0].rule_id, "SEC-002");
        assert_eq!(prod[0].severity, Severity::High);
        assert!(!prod[0].redacted_snippet.contains(&synthetic_pat));

        let test_ctx = scanner.scan(&source, &FixedContext(AstScope::TestCode));
        assert_eq!(test_ctx.len(), 1);
        assert_eq!(test_ctx[0].severity, Severity::Low);
        assert!(test_ctx[0].confidence_score < prod[0].confidence_score);
        Ok(())
    }
}
