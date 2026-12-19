//! Core domain types, traits, and error definitions for `rustaud`.
//!
//! This crate intentionally contains no filesystem, network, or Git I/O so that
//! every analysis plane can depend on it with minimal compile-time overhead.

use std::borrow::Cow;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Core error type returned across `rustaud` domain operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// A confidence score or modifier fell outside `0.0..=1.0`.
    #[error("invalid confidence value {value}: expected range 0.0..=1.0")]
    InvalidConfidence {
        /// The offending value.
        value: f32,
    },

    /// A CVSS base score fell outside `0.0..=10.0`.
    #[error("invalid CVSS base score {score}: expected range 0.0..=10.0")]
    InvalidCvssScore {
        /// The offending score.
        score: f32,
    },

    /// An unsupported CVSS specification version was supplied.
    #[error("unsupported CVSS version `{version}`: expected \"3.1\" or \"4.0\"")]
    UnsupportedCvssVersion {
        /// The unsupported version string.
        version: String,
    },
}

/// Analysis layer that originated a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisLayer {
    /// Lexical and Shannon entropy secret detection.
    Secrets,
    /// Structural AST static application security testing.
    Sast,
    /// Infrastructure-as-Code auditing (Dockerfile, Kubernetes, CI YAML).
    Iac,
    /// Finding elevated or synthesized via cross-layer correlation.
    Correlated,
}

/// Normalized severity level of a security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Informational observation with minimal direct risk.
    Info,
    /// Low-severity issue or heavily attenuated finding.
    Low,
    /// Medium-severity weakness or hardening gap.
    Medium,
    /// High-severity vulnerability or confirmed credential exposure.
    High,
    /// Critical risk, typically confirmed or elevated via correlation.
    Critical,
}

impl Severity {
    /// Escalates the severity by one level, saturating at [`Severity::Critical`].
    #[must_use]
    pub const fn escalate(self) -> Self {
        match self {
            Self::Info => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High | Self::Critical => Self::Critical,
        }
    }

    /// Downgrades the severity by one level, saturating at [`Severity::Info`].
    #[must_use]
    pub const fn downgrade(self) -> Self {
        match self {
            Self::Info | Self::Low => Self::Info,
            Self::Medium => Self::Low,
            Self::High => Self::Medium,
            Self::Critical => Self::High,
        }
    }
}

/// Categorical confidence level associated with a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// Low confidence (e.g., detected inside test code or mocks).
    Low,
    /// Medium confidence requiring triage.
    Medium,
    /// High confidence suitable for CI/CD gating.
    High,
}

impl Confidence {
    /// Maps a normalized confidence score (`0.0..=1.0`) to a categorical bucket.
    #[must_use]
    pub fn from_score(score: f32) -> Self {
        if score >= 0.75 {
            Self::High
        } else if score >= 0.45 {
            Self::Medium
        } else {
            Self::Low
        }
    }
}

/// Exact location of a finding in a repository file or Git commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    /// Path relative to the scanned repository root.
    pub file_path: String,
    /// Starting line number (1-based).
    pub start_line: usize,
    /// Starting column number (1-based).
    pub start_column: usize,
    /// Ending line number (1-based).
    pub end_line: usize,
    /// Ending column number (1-based).
    pub end_column: usize,
    /// Commit SHA when the finding originates from Git history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_commit: Option<String>,
}

/// Syntactic scope around a detected pattern, extracted by `rustaud-ast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AstScope {
    /// Production runtime code.
    ProductionCode,
    /// Unit or integration test code (e.g., `#[test]`, `def test_`).
    TestCode,
    /// Mock implementations, fixtures, or synthetic sample data.
    MockOrFixture,
    /// Comments or documentation strings.
    CommentOrDoc,
    /// Infrastructure definitions (Dockerfile, Kubernetes, CI workflows).
    Infrastructure,
    /// Fallback when no AST grammar is available for the artifact.
    Unknown,
}

impl AstScope {
    /// Default multiplicative confidence modifier applied for this scope.
    #[must_use]
    pub const fn default_confidence_modifier(self) -> f32 {
        match self {
            Self::ProductionCode | Self::Infrastructure => 1.0,
            Self::Unknown => 0.9,
            Self::CommentOrDoc => 0.4,
            Self::MockOrFixture => 0.3,
            Self::TestCode => 0.25,
        }
    }
}

/// Contextual AST metadata attached to a finding to reduce false positives.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AstContext {
    /// Syntactic scope containing the finding.
    pub scope: AstScope,
    /// Detected language or artifact format (e.g., `"rust"`, `"python"`, `"dockerfile"`).
    pub language: String,
    /// Enclosing function, method, Docker stage, or CI job symbol name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    /// Multiplicative confidence modifier in `0.0..=1.0`.
    pub confidence_modifier: f32,
}

impl AstContext {
    /// Constructs a new [`AstContext`] using the scope's default modifier.
    #[must_use]
    pub fn for_scope(scope: AstScope, language: impl Into<String>) -> Self {
        Self {
            scope,
            language: language.into(),
            enclosing_symbol: None,
            confidence_modifier: scope.default_confidence_modifier(),
        }
    }

    /// Returns a fallback context for files without an active AST grammar.
    #[must_use]
    pub fn unknown(language: impl Into<String>) -> Self {
        Self::for_scope(AstScope::Unknown, language)
    }
}

/// CVSS score supporting version `"3.1"` (default) and `"4.0"`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CvssScore {
    /// CVSS specification version (`"3.1"` or `"4.0"`).
    #[serde(default = "default_cvss_version")]
    pub version: String,
    /// Numeric base score (`0.0..=10.0`).
    pub base_score: f32,
    /// Full CVSS vector string.
    pub vector: String,
}

fn default_cvss_version() -> String {
    "3.1".to_owned()
}

impl CvssScore {
    /// Creates a validated CVSS v3.1 score.
    pub fn v3_1(base_score: f32, vector: impl Into<String>) -> Result<Self, CoreError> {
        Self::new("3.1", base_score, vector)
    }

    /// Creates a validated CVSS score for `"3.1"` or `"4.0"`.
    pub fn new(
        version: impl Into<String>,
        base_score: f32,
        vector: impl Into<String>,
    ) -> Result<Self, CoreError> {
        let version = version.into();
        if version != "3.1" && version != "4.0" {
            return Err(CoreError::UnsupportedCvssVersion { version });
        }
        if !(0.0..=10.0).contains(&base_score) {
            return Err(CoreError::InvalidCvssScore { score: base_score });
        }
        Ok(Self {
            version,
            base_score,
            vector: vector.into(),
        })
    }
}

/// Normative and threat-intelligence traceability references for a finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormativeMapping {
    /// Common Weakness Enumeration identifiers (e.g., `["CWE-798"]`).
    #[serde(default)]
    pub cwe: Vec<String>,
    /// ISO/IEC 27002:2022 controls (e.g., `["A.5.17", "A.8.24"]`).
    #[serde(default)]
    pub iso_27002_2022: Vec<String>,
    /// OWASP ASVS requirements (e.g., `["V2.10.4"]`).
    #[serde(default)]
    pub owasp_asvs: Vec<String>,
    /// MITRE ATT&CK techniques or tactics (e.g., `["T1552.001"]`).
    #[serde(default)]
    pub mitre_attack: Vec<String>,
}

/// Unified security finding emitted by any `rustaud` analysis plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Deterministic unique identifier for deduplication and correlation.
    pub id: String,
    /// Rule identifier (e.g., `SEC-001`, `SAST-001`, `IAC-001`).
    pub rule_id: String,
    /// Concise, actionable title.
    pub title: String,
    /// Technical explanation of the risk.
    pub description: String,
    /// Analysis plane that originated the finding.
    pub layer: AnalysisLayer,
    /// Effective severity (may be escalated by cross-layer correlation).
    pub severity: Severity,
    /// Original rule severity prior to correlation.
    pub base_severity: Severity,
    /// Categorical confidence bucket.
    pub confidence: Confidence,
    /// Normalized confidence score (`0.0..=1.0`) for experimental metrics.
    pub confidence_score: f32,
    /// Exact location in source code or Git history.
    pub location: SourceLocation,
    /// Syntactic AST context surrounding the finding.
    pub ast_context: AstContext,
    /// Normative mappings (CWE, ISO/IEC 27002:2022, OWASP ASVS, MITRE ATT&CK).
    pub normative: NormativeMapping,
    /// Optional CVSS score (`"3.1"` default or `"4.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<CvssScore>,
    /// Identifiers of correlated findings that influenced this finding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub correlated_with: Vec<String>,
    /// Sanitized/redacted evidence snippet (never stores raw secrets).
    pub redacted_snippet: String,
}

/// Immutable, shareable source artifact passed across `rayon` worker threads.
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Repository-relative path of the file.
    pub path: Arc<str>,
    /// UTF-8 file contents shared zero-copy via `Arc<str>`.
    pub content: Arc<str>,
    /// Optional commit SHA when loaded from Git history.
    pub git_commit: Option<Arc<str>>,
}

impl SourceFile {
    /// Creates a new [`SourceFile`] from working-tree contents.
    #[must_use]
    pub fn from_working_tree(path: impl Into<Arc<str>>, content: impl Into<Arc<str>>) -> Self {
        Self {
            path: path.into(),
            content: content.into(),
            git_commit: None,
        }
    }

    /// Returns a borrowed view of the file contents for zero-copy scanning.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.content
    }
}

/// Masks a potentially sensitive token so reports never leak raw credentials.
///
/// Uses `Cow<'a, str>` to avoid unnecessary allocation for empty inputs.
#[must_use]
pub fn redact_secret<'a>(raw: &'a str) -> Cow<'a, str> {
    if raw.is_empty() {
        return Cow::Borrowed("");
    }
    let char_count = raw.chars().count();
    if char_count <= 8 {
        return Cow::Owned("*".repeat(char_count));
    }
    let prefix: String = raw.chars().take(4).collect();
    let suffix: String = raw.chars().skip(char_count - 4).collect();
    Cow::Owned(format!("{prefix}****{suffix}"))
}

/// Trait implemented by any layer scanner operating on a [`SourceFile`].
pub trait Scanner: Send + Sync {
    /// Analyzes the given source file and returns discovered findings.
    fn scan(&self, source: &SourceFile, context: &dyn ContextProvider) -> Vec<Finding>;
}

/// Provides syntactic [`AstContext`] for a given line in a [`SourceFile`].
pub trait ContextProvider: Send + Sync {
    /// Returns the AST context covering `line` (1-based).
    fn context_at(&self, source: &SourceFile, line: usize) -> AstContext;
}

/// Cross-layer correlator that adjusts findings using multi-plane signals.
pub trait Correlator: Send + Sync {
    /// Correlates findings across layers, escalating severities when combined risk applies.
    fn correlate(&self, findings: &mut [Finding]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cvss_score_validates_versions_and_bounds() {
        let valid = CvssScore::v3_1(8.6, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N");
        assert!(valid.is_ok());

        let valid_v4 = CvssScore::new("4.0", 9.1, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N");
        assert!(valid_v4.is_ok());

        assert!(CvssScore::new("2.0", 5.0, "AV:N").is_err());
        assert!(CvssScore::v3_1(10.5, "invalid").is_err());
    }

    #[test]
    fn redact_secret_masks_sensitive_values() {
        assert_eq!(redact_secret(""), "");
        assert_eq!(redact_secret("short"), "*****");
        assert_eq!(redact_secret("AKIAIOSFODNN7EXAMPLE"), "AKIA****MPLE");
    }

    #[test]
    fn severity_escalates_and_saturates_at_critical() {
        assert_eq!(Severity::Low.escalate(), Severity::Medium);
        assert_eq!(Severity::High.escalate(), Severity::Critical);
        assert_eq!(Severity::Critical.escalate(), Severity::Critical);
    }

    #[test]
    fn finding_round_trips_through_serde_json() -> Result<(), Box<dyn std::error::Error>> {
        let finding = Finding {
            id: "finding-001".to_owned(),
            rule_id: "SEC-001".to_owned(),
            title: "AWS Access Key ID".to_owned(),
            description: "Potential hardcoded credential.".to_owned(),
            layer: AnalysisLayer::Secrets,
            severity: Severity::High,
            base_severity: Severity::High,
            confidence: Confidence::High,
            confidence_score: 0.85,
            location: SourceLocation {
                file_path: "src/config.rs".to_owned(),
                start_line: 10,
                start_column: 12,
                end_line: 10,
                end_column: 32,
                git_commit: None,
            },
            ast_context: AstContext::for_scope(AstScope::ProductionCode, "rust"),
            normative: NormativeMapping {
                cwe: vec!["CWE-798".to_owned()],
                iso_27002_2022: vec!["A.5.17".to_owned()],
                owasp_asvs: vec!["V2.10.4".to_owned()],
                mitre_attack: vec!["T1552.001".to_owned()],
            },
            cvss: Some(CvssScore::v3_1(
                8.6,
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            )?),
            correlated_with: Vec::new(),
            redacted_snippet: redact_secret("AKIAIOSFODNN7EXAMPLE").into_owned(),
        };

        let json = serde_json::to_string(&finding)?;
        let decoded: Finding = serde_json::from_str(&json)?;
        assert_eq!(finding, decoded);
        Ok(())
    }
}
