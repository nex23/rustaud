//! Secret detection plane combining `aho-corasick`, `regex`, and Shannon entropy.
//!
//! Confidence scores are dynamically attenuated using [`AstContext`] provided by
//! `rustaud-ast` to reduce false positives in tests, mocks, and comments.

use std::collections::HashMap;
use std::sync::Arc;

use aho_corasick::AhoCorasick;
use regex::Regex;
use rustaud_core::{
    AnalysisLayer, AstContext, Confidence, ContextProvider, Finding, NormativeMapping, Scanner,
    Severity, SourceFile, SourceLocation, redact_secret,
};
use thiserror::Error;

/// Errors raised while compiling secret detection patterns.
#[derive(Debug, Error)]
pub enum SecretScannerError {
    /// Failed to compile the Aho-Corasick prefix automaton.
    #[error("failed to build prefix automaton: {0}")]
    AutomatonBuild(#[from] aho_corasick::BuildError),

    /// Failed to compile a rule regular expression.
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
    /// Normative mappings attached to emitted findings.
    pub normative: NormativeMapping,
}

/// Stateless, thread-safe secret scanner operating over `&SourceFile`.
#[derive(Debug, Clone)]
pub struct SecretScanner {
    rules: Arc<[SecretRule]>,
    prefilter: Arc<AhoCorasick>,
}

impl SecretScanner {
    /// Compiles a [`SecretScanner`] from a list of [`SecretRule`] definitions.
    pub fn new(rules: Vec<SecretRule>) -> Result<Self, SecretScannerError> {
        let prefixes: Vec<&str> = rules
            .iter()
            .flat_map(|rule| rule.prefixes.iter().map(String::as_str))
            .collect();
        let prefilter = AhoCorasick::new(prefixes)?;
        Ok(Self {
            rules: Arc::from(rules),
            prefilter: Arc::new(prefilter),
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
        if self.rules.is_empty() || !self.prefilter.is_match(source.as_str()) {
            return Vec::new();
        }

        let mut findings = Vec::new();
        for (line_idx, line) in source.as_str().lines().enumerate() {
            let line_number = line_idx + 1;
            let ast_context = context.context_at(source, line_number);

            for rule in self.rules.iter() {
                for matched in rule.pattern.find_iter(line) {
                    let candidate = matched.as_str();
                    if shannon_entropy(candidate) < rule.min_entropy {
                        continue;
                    }
                    let adjusted_confidence =
                        (rule.base_confidence * ast_context.confidence_modifier).clamp(0.0, 1.0);
                    let id = format!("{}:{}:{}", rule.id, source.path, line_number);
                    findings.push(Finding {
                        id,
                        rule_id: rule.id.clone(),
                        title: rule.title.clone(),
                        description: rule.description.clone(),
                        layer: AnalysisLayer::Secrets,
                        severity: rule.severity,
                        base_severity: rule.severity,
                        confidence: Confidence::from_score(adjusted_confidence),
                        confidence_score: adjusted_confidence,
                        location: SourceLocation {
                            file_path: source.path.to_string(),
                            start_line: line_number,
                            start_column: matched.start() + 1,
                            end_line: line_number,
                            end_column: matched.end() + 1,
                            git_commit: source.git_commit.as_ref().map(ToString::to_string),
                        },
                        ast_context: AstContext {
                            scope: ast_context.scope,
                            language: ast_context.language.clone(),
                            enclosing_symbol: ast_context.enclosing_symbol.clone(),
                            confidence_modifier: ast_context.confidence_modifier,
                        },
                        normative: rule.normative.clone(),
                        cvss: None,
                        correlated_with: Vec::new(),
                        redacted_snippet: redact_secret(candidate).into_owned(),
                    });
                }
            }
        }
        findings
    }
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
    use rustaud_core::AstScope;

    use super::*;

    struct FixedContext(AstScope);

    impl ContextProvider for FixedContext {
        fn context_at(&self, _source: &SourceFile, _line: usize) -> AstContext {
            AstContext::for_scope(self.0, "rust")
        }
    }

    #[test]
    fn shannon_entropy_distinguishes_uniform_vs_random_strings() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("AAAAAAAAAAAAAAAAAAAA"), 0.0);
        assert!(shannon_entropy("AKIAIOSFODNN7EXAMPLE") > 3.5);
    }

    #[test]
    fn ast_context_attenuates_secret_confidence_in_tests() -> Result<(), Box<dyn std::error::Error>>
    {
        let rule = SecretRule {
            id: "SEC-001".to_owned(),
            title: "AWS Access Key ID".to_owned(),
            description: "Test rule".to_owned(),
            severity: Severity::High,
            base_confidence: 0.85,
            prefixes: vec!["AKIA".to_owned()],
            pattern: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")?,
            min_entropy: 3.5,
            normative: NormativeMapping::default(),
        };
        let scanner = SecretScanner::new(vec![rule])?;
        let source = SourceFile::from_working_tree(
            "src/test.rs",
            "const KEY: &str = \"AKIAIOSFODNN7EXAMPLE\";",
        );

        let prod_findings = scanner.scan(&source, &FixedContext(AstScope::ProductionCode));
        let test_findings = scanner.scan(&source, &FixedContext(AstScope::TestCode));

        assert_eq!(prod_findings.len(), 1);
        assert_eq!(test_findings.len(), 1);
        assert!(test_findings[0].confidence_score < prod_findings[0].confidence_score);
        assert_eq!(prod_findings[0].redacted_snippet, "AKIA****MPLE");
        Ok(())
    }
}
