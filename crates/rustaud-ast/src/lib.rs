//! Decoupled syntactic AST, SAST, and IaC analysis interfaces for `rustaud`.
//!
//! Concrete `tree-sitter` grammars (`rust`, `python`, `javascript`) are enabled
//! via default Cargo features and can be toggled individually.

pub mod iac;
#[cfg(any(feature = "rust", feature = "python", feature = "javascript"))]
pub mod treesitter;

use std::collections::HashMap;
use std::sync::Arc;

use rustaud_core::{AstContext, AstScope, ContextProvider, Finding, SourceFile};
use thiserror::Error;

pub use crate::iac::{DockerfileAnalyzer, IacRule, YamlIacAnalyzer};
#[cfg(any(feature = "rust", feature = "python", feature = "javascript"))]
pub use crate::treesitter::{SastRule, SupportedLanguage, TreeSitterAnalyzer, attenuate_severity};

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

    /// Creates a registry pre-populated with all enabled `tree-sitter` analyzers.
    #[cfg(any(feature = "rust", feature = "python", feature = "javascript"))]
    #[must_use]
    pub fn with_default_analyzers(sast_rules: &[SastRule]) -> Self {
        Self::with_rules(sast_rules, &[])
    }

    /// Creates a registry with both enabled `tree-sitter` SAST analyzers and IaC analyzers.
    #[must_use]
    pub fn with_rules(
        #[cfg_attr(
            not(any(feature = "rust", feature = "python", feature = "javascript")),
            allow(unused_variables)
        )]
        sast_rules: &[SastRule],
        iac_rules: &[IacRule],
    ) -> Self {
        let mut registry = Self::new();
        #[cfg(any(feature = "rust", feature = "python", feature = "javascript"))]
        for kind in [
            SupportedLanguage::Rust,
            SupportedLanguage::Python,
            SupportedLanguage::JavaScript,
        ] {
            if let Ok(analyzer) = TreeSitterAnalyzer::new(kind, sast_rules) {
                registry.register(Arc::new(analyzer));
            }
        }
        registry.register(Arc::new(DockerfileAnalyzer::new(iac_rules)));
        registry.register(Arc::new(YamlIacAnalyzer::new(iac_rules)));
        registry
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

    /// Runs registered SAST/IaC AST analyzers against `source`.
    #[must_use]
    pub fn analyze_source(&self, source: &SourceFile) -> Vec<Finding> {
        let language = Self::detect_language(&source.path);
        match self.get(&language) {
            Some(analyzer) => analyzer.analyze(source),
            None => Vec::new(),
        }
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
        if lower.ends_with(".js") || lower.ends_with(".ts") || lower.ends_with(".mjs") {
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
    use rustaud_core::{NormativeMapping, Severity};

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
        assert_eq!(
            LanguageRegistry::detect_language("web/app.test.js").as_str(),
            "javascript"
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

    #[cfg(feature = "rust")]
    #[test]
    fn rust_ast_detects_cfg_test_attr_test_and_comments() {
        let registry = LanguageRegistry::with_default_analyzers(&[]);
        let source = SourceFile::from_working_tree(
            "src/lib.rs",
            r#"// top comment
fn prod_fn() {
    let x = 1;
}

#[test]
fn unit_check() {
    let secret = "dummy";
}

#[cfg(test)]
mod tests {
    fn helper() {
        let k = "value";
    }
}
"#,
        );

        assert_eq!(
            registry.context_at(&source, 1).scope,
            AstScope::CommentOrDoc
        );
        assert_eq!(
            registry.context_at(&source, 3).scope,
            AstScope::ProductionCode
        );
        assert_eq!(registry.context_at(&source, 8).scope, AstScope::TestCode);
        assert_eq!(registry.context_at(&source, 14).scope, AstScope::TestCode);
    }

    #[cfg(feature = "python")]
    #[test]
    fn python_ast_detects_test_functions_classes_and_comments() {
        let registry = LanguageRegistry::with_default_analyzers(&[]);
        let source = SourceFile::from_working_tree(
            "app/check.py",
            r#"# comment line
def real_func():
    x = 1

def test_auth():
    k = "synthetic"

class TestSuite:
    def run(self):
        v = 2
"#,
        );

        assert_eq!(
            registry.context_at(&source, 1).scope,
            AstScope::CommentOrDoc
        );
        assert_eq!(
            registry.context_at(&source, 3).scope,
            AstScope::ProductionCode
        );
        assert_eq!(registry.context_at(&source, 6).scope, AstScope::TestCode);
        assert_eq!(registry.context_at(&source, 10).scope, AstScope::TestCode);
    }

    #[cfg(feature = "javascript")]
    #[test]
    fn javascript_ast_detects_describe_it_test_and_comments() {
        let registry = LanguageRegistry::with_default_analyzers(&[]);
        let source = SourceFile::from_working_tree(
            "web/app.js",
            r#"// js comment
function runProd() {
  return 1;
}
describe("suite", () => {
  it("works", () => {
    const token = "abc";
  });
});
"#,
        );

        assert_eq!(
            registry.context_at(&source, 1).scope,
            AstScope::CommentOrDoc
        );
        assert_eq!(
            registry.context_at(&source, 3).scope,
            AstScope::ProductionCode
        );
        assert_eq!(registry.context_at(&source, 7).scope, AstScope::TestCode);
    }

    #[cfg(feature = "python")]
    #[test]
    fn sast_001_detects_os_system_in_python_and_ignores_comments() {
        let rule = SastRule {
            id: "SAST-001".to_owned(),
            title: "Unsafe OS Command Execution".to_owned(),
            description: "Avoid os.system".to_owned(),
            severity: Severity::High,
            base_confidence: 0.78,
            languages: vec!["python".to_owned()],
            query: r#"(call function: (attribute attribute: (identifier) @fn) (#match? @fn "^(system|popen)$"))"#.to_owned(),
            language_queries: HashMap::new(),
            normative: NormativeMapping {
                cwe: vec!["CWE-78".to_owned()],
                iso_27002_2022: vec!["A.8.28".to_owned()],
                owasp_asvs: vec!["V5.3.8".to_owned()],
                mitre_attack: vec!["T1059".to_owned()],
            },
            cvss: None,
        };
        let registry = LanguageRegistry::with_default_analyzers(&[rule]);
        let source = SourceFile::from_working_tree(
            "app/runner.py",
            "import os\n# os.system('ignored')\nos.system(user_cmd)\n",
        );

        let findings = registry.analyze_source(&source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "SAST-001");
        assert_eq!(findings[0].location.start_line, 3);
        assert_eq!(findings[0].severity, Severity::High);
    }

    #[cfg(all(feature = "python", feature = "javascript"))]
    #[test]
    fn sast_002_detects_dangerous_eval_in_python_and_javascript() {
        let mut overrides = HashMap::new();
        overrides.insert(
            "javascript".to_owned(),
            r#"(call_expression function: (identifier) @fn (#match? @fn "^(eval|exec)$"))"#
                .to_owned(),
        );
        let rule = SastRule {
            id: "SAST-002".to_owned(),
            title: "Dangerous Dynamic Code Evaluation".to_owned(),
            description: "Avoid eval/exec".to_owned(),
            severity: Severity::High,
            base_confidence: 0.80,
            languages: vec!["python".to_owned(), "javascript".to_owned()],
            query: r#"(call function: (identifier) @fn (#match? @fn "^(eval|exec)$"))"#.to_owned(),
            language_queries: overrides,
            normative: NormativeMapping::default(),
            cvss: None,
        };
        let registry = LanguageRegistry::with_default_analyzers(&[rule]);

        let py =
            SourceFile::from_working_tree("app/calc.py", "def run(expr):\n    return eval(expr)\n");
        let py_findings = registry.analyze_source(&py);
        assert_eq!(py_findings.len(), 1);
        assert_eq!(py_findings[0].rule_id, "SAST-002");

        let js = SourceFile::from_working_tree(
            "web/calc.js",
            "function run(expr) {\n  return eval(expr);\n}\n",
        );
        let js_findings = registry.analyze_source(&js);
        assert_eq!(js_findings.len(), 1);
        assert_eq!(js_findings[0].rule_id, "SAST-002");
    }
}
