//! Decoupled syntactic AST, SAST, and IaC analysis interfaces for `rustaud`.
//!
//! Concrete `tree-sitter` grammars (e.g., Python, Rust, YAML, Dockerfile) are
//! intentionally deferred to optional Cargo features so the core workspace
//! compiles cleanly and quickly during early development.

use std::collections::HashMap;
use std::sync::Arc;

use rustaud_core::{AstContext, AstScope, ContextProvider, Finding, SourceFile};
use thiserror::Error;

/// Errors emitted by AST parsing or query registration.
#[derive(Debug, Error)]
pub enum AstError {
    /// No analyzer is registered for the requested language identifier.
    #[error("unsupported language `{language}`")]
    UnsupportedLanguage {
        /// Language identifier that failed lookup.
        language: String,
    },

    /// A SAST or IaC structural query failed validation.
    #[error("invalid query for rule `{rule_id}`: {reason}")]
    InvalidQuery {
        /// Rule identifier.
        rule_id: String,
        /// Explanation of the validation failure.
        reason: String,
    },
}

/// Supported artifact languages and infrastructure formats.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LanguageId(String);

impl LanguageId {
    /// Constructs a normalized lowercase language identifier.
    #[must_use]
    pub fn new(id: impl AsRef<str>) -> Self {
        Self(id.as_ref().to_ascii_lowercase())
    }

    /// Returns the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Trait implemented by language-specific AST backends (e.g., `tree-sitter`).
pub trait AstAnalyzer: Send + Sync {
    /// Language identifier handled by this analyzer.
    fn language(&self) -> &LanguageId;

    /// Classifies the syntactic scope at a 1-based line inside `source`.
    fn classify_scope(&self, source: &SourceFile, line: usize) -> AstContext;

    /// Executes structural SAST or IaC rules against `source`.
    fn analyze(&self, source: &SourceFile) -> Vec<Finding>;
}

/// Thread-safe registry mapping file extensions / filenames to [`AstAnalyzer`]s.
#[derive(Default)]
pub struct LanguageRegistry {
    analyzers: HashMap<LanguageId, Arc<dyn AstAnalyzer>>,
}

impl LanguageRegistry {
    /// Creates an empty language registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a language analyzer implementation.
    pub fn register(&mut self, analyzer: Arc<dyn AstAnalyzer>) {
        self.analyzers.insert(analyzer.language().clone(), analyzer);
    }

    /// Looks up an analyzer by language identifier.
    #[must_use]
    pub fn get(&self, language: &LanguageId) -> Option<&Arc<dyn AstAnalyzer>> {
        self.analyzers.get(language)
    }

    /// Detects the likely language or IaC format from a file path.
    #[must_use]
    pub fn detect_language(path: &str) -> LanguageId {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with("dockerfile") || lower.contains("dockerfile.") {
            return LanguageId::new("dockerfile");
        }
        if lower.ends_with(".rs") {
            return LanguageId::new("rust");
        }
        if lower.ends_with(".py") {
            return LanguageId::new("python");
        }
        if lower.ends_with(".yml") || lower.ends_with(".yaml") {
            return LanguageId::new("yaml");
        }
        if lower.ends_with(".js") || lower.ends_with(".ts") {
            return LanguageId::new("javascript");
        }
        LanguageId::new("unknown")
    }
}

impl ContextProvider for LanguageRegistry {
    fn context_at(&self, source: &SourceFile, line: usize) -> AstContext {
        let language = Self::detect_language(&source.path);
        if let Some(analyzer) = self.get(&language) {
            return analyzer.classify_scope(source, line);
        }
        if matches!(language.as_str(), "dockerfile" | "yaml") {
            return AstContext::for_scope(AstScope::Infrastructure, language.as_str());
        }
        AstContext::unknown(language.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_languages_and_iac_formats_from_paths() {
        assert_eq!(
            LanguageRegistry::detect_language("Dockerfile").as_str(),
            "dockerfile"
        );
        assert_eq!(
            LanguageRegistry::detect_language("k8s/deploy.yaml").as_str(),
            "yaml"
        );
        assert_eq!(
            LanguageRegistry::detect_language("src/main.rs").as_str(),
            "rust"
        );
        assert_eq!(
            LanguageRegistry::detect_language("app/views.py").as_str(),
            "python"
        );
    }

    #[test]
    fn registry_defaults_infrastructure_scope_for_dockerfile() {
        let registry = LanguageRegistry::new();
        let source = SourceFile::from_working_tree("Dockerfile", "FROM alpine:3.20\n");
        let ctx = registry.context_at(&source, 1);
        assert_eq!(ctx.scope, AstScope::Infrastructure);
        assert_eq!(ctx.language, "dockerfile");
    }
}
