//! Concrete `tree-sitter` backends for scope classification and SAST queries.

use std::collections::HashMap;
use std::sync::Arc;

use rustaud_core::{
    AnalysisLayer, AstContext, AstScope, Confidence, CvssScore, Finding, NormativeMapping,
    Severity, SourceFile, SourceLocation,
};
use streaming_iterator::StreamingIterator;
use tree_sitter::{Language, Node, Parser, Point, Query, QueryCursor};

use crate::{AstAnalyzer, AstError, LanguageId};

/// Supported `tree-sitter` languages in `rustaud-ast`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SupportedLanguage {
    /// Rust source files (`.rs`).
    Rust,
    /// Python source files (`.py`).
    Python,
    /// JavaScript / TypeScript source files (`.js`, `.ts`).
    JavaScript,
}

impl SupportedLanguage {
    /// Returns the normalized [`LanguageId`] for this language.
    #[must_use]
    pub fn language_id(self) -> LanguageId {
        match self {
            Self::Rust => LanguageId::new("rust"),
            Self::Python => LanguageId::new("python"),
            Self::JavaScript => LanguageId::new("javascript"),
        }
    }

    /// Returns the compiled `tree-sitter` [`Language`] if its feature is enabled.
    #[must_use]
    pub fn grammar(self) -> Option<Language> {
        match self {
            #[cfg(feature = "rust")]
            Self::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
            #[cfg(not(feature = "rust"))]
            Self::Rust => None,

            #[cfg(feature = "python")]
            Self::Python => Some(tree_sitter_python::LANGUAGE.into()),
            #[cfg(not(feature = "python"))]
            Self::Python => None,

            #[cfg(feature = "javascript")]
            Self::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
            #[cfg(not(feature = "javascript"))]
            Self::JavaScript => None,
        }
    }
}

/// Declarative SAST query definition compiled into a [`TreeSitterAnalyzer`].
#[derive(Debug, Clone)]
pub struct SastRule {
    /// Unique rule identifier (e.g., `SAST-001`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Risk description.
    pub description: String,
    /// Base severity prior to contextual adjustment.
    pub severity: Severity,
    /// Base confidence (`0.0..=1.0`).
    pub base_confidence: f32,
    /// Target languages (e.g., `["python"]`).
    pub languages: Vec<String>,
    /// Default `tree-sitter` S-expression query string.
    pub query: String,
    /// Optional per-language query overrides (keyed by lowercase language name).
    pub language_queries: HashMap<String, String>,
    /// Normative mappings attached to emitted findings.
    pub normative: NormativeMapping,
    /// Optional CVSS metadata.
    pub cvss: Option<CvssScore>,
}

struct CompiledSastQuery {
    rule: SastRule,
    query: Query,
}

/// Thread-safe `tree-sitter` analyzer for one supported language.
pub struct TreeSitterAnalyzer {
    kind: SupportedLanguage,
    language_id: LanguageId,
    grammar: Language,
    sast_queries: Arc<[CompiledSastQuery]>,
}

impl TreeSitterAnalyzer {
    /// Creates a new analyzer for `kind`, compiling any compatible `sast_rules`.
    pub fn new(kind: SupportedLanguage, sast_rules: &[SastRule]) -> Result<Self, AstError> {
        let language_id = kind.language_id();
        let grammar = kind
            .grammar()
            .ok_or_else(|| AstError::UnsupportedLanguage {
                language: language_id.as_str().to_owned(),
            })?;

        let mut compiled = Vec::new();
        for rule in sast_rules {
            let targets_lang = rule
                .languages
                .iter()
                .any(|l| l.eq_ignore_ascii_case(language_id.as_str()));
            if !targets_lang {
                continue;
            }
            let query_src = rule
                .language_queries
                .get(language_id.as_str())
                .map_or(rule.query.as_str(), String::as_str);
            // Queries written for one grammar (e.g., Python's `call.function.attribute`)
            // may legitimately fail to compile against another grammar; skip cleanly.
            if let Ok(query) = Query::new(&grammar, query_src) {
                compiled.push(CompiledSastQuery {
                    rule: rule.clone(),
                    query,
                });
            }
        }

        Ok(Self {
            kind,
            language_id,
            grammar,
            sast_queries: Arc::from(compiled),
        })
    }

    /// Classifies the syntactic scope at a 1-based `(line, column)` location.
    #[must_use]
    pub fn classify_scope_at(&self, source: &SourceFile, line: usize, column: usize) -> AstContext {
        let text = source.as_str();
        let mut parser = Parser::new();
        if parser.set_language(&self.grammar).is_err() {
            return AstContext::unknown(self.language_id.as_str());
        }
        let Some(tree) = parser.parse(text, None) else {
            return AstContext::unknown(self.language_id.as_str());
        };

        let row = line.saturating_sub(1);
        let col = if column > 0 {
            column.saturating_sub(1)
        } else {
            first_non_ws_col(text, row)
        };
        let point = Point::new(row, col);

        let root = tree.root_node();
        let Some(node) = root.descendant_for_point_range(point, point) else {
            return AstContext::for_scope(AstScope::ProductionCode, self.language_id.as_str());
        };

        let (scope, enclosing_symbol) = self.inspect_ancestors(node, text.as_bytes());
        let mut ctx = AstContext::for_scope(scope, self.language_id.as_str());
        ctx.enclosing_symbol = enclosing_symbol;
        ctx
    }

    fn inspect_ancestors(&self, start: Node<'_>, src: &[u8]) -> (AstScope, Option<String>) {
        let mut enclosing_symbol: Option<String> = None;
        let mut saw_mock = false;
        let mut current = Some(start);

        while let Some(node) = current {
            let kind = node.kind();

            if is_comment_kind(kind) {
                return (AstScope::CommentOrDoc, enclosing_symbol);
            }

            match self.kind {
                SupportedLanguage::Rust => {
                    if matches!(kind, "function_item" | "mod_item") {
                        let name = node_name(node, src);
                        if enclosing_symbol.is_none() {
                            enclosing_symbol.clone_from(&name);
                        }
                        if has_rust_test_attr(node, src) {
                            return (AstScope::TestCode, enclosing_symbol);
                        }
                        if let Some(ref n) = name
                            && is_mock_or_fixture_name(n)
                        {
                            saw_mock = true;
                        }
                    }
                }
                SupportedLanguage::Python => {
                    if kind == "function_definition" {
                        let name = node_name(node, src);
                        if enclosing_symbol.is_none() {
                            enclosing_symbol.clone_from(&name);
                        }
                        if let Some(ref n) = name {
                            if n.starts_with("test_") {
                                return (AstScope::TestCode, enclosing_symbol);
                            }
                            if is_mock_or_fixture_name(n) {
                                saw_mock = true;
                            }
                        }
                    } else if kind == "class_definition" {
                        let name = node_name(node, src);
                        if enclosing_symbol.is_none() {
                            enclosing_symbol.clone_from(&name);
                        }
                        if let Some(ref n) = name {
                            if n.starts_with("Test") {
                                return (AstScope::TestCode, enclosing_symbol);
                            }
                            if is_mock_or_fixture_name(n) {
                                saw_mock = true;
                            }
                        }
                    }
                }
                SupportedLanguage::JavaScript => {
                    if kind == "call_expression"
                        && let Some(func) = node.child_by_field_name("function")
                        && let Ok(callee) = func.utf8_text(src)
                    {
                        let base = callee.split('.').next().unwrap_or(callee);
                        if matches!(base, "describe" | "it" | "test") {
                            if enclosing_symbol.is_none() {
                                enclosing_symbol = Some(base.to_owned());
                            }
                            return (AstScope::TestCode, enclosing_symbol);
                        }
                    } else if matches!(kind, "function_declaration" | "variable_declarator") {
                        let name = node_name(node, src);
                        if enclosing_symbol.is_none() {
                            enclosing_symbol.clone_from(&name);
                        }
                        if let Some(ref n) = name
                            && is_mock_or_fixture_name(n)
                        {
                            saw_mock = true;
                        }
                    }
                }
            }

            current = node.parent();
        }

        if saw_mock {
            (AstScope::MockOrFixture, enclosing_symbol)
        } else {
            (AstScope::ProductionCode, enclosing_symbol)
        }
    }
}

impl AstAnalyzer for TreeSitterAnalyzer {
    fn language(&self) -> &LanguageId {
        &self.language_id
    }

    fn classify_scope(&self, source: &SourceFile, line: usize) -> AstContext {
        self.classify_scope_at(source, line, 0)
    }

    fn analyze(&self, source: &SourceFile) -> Vec<Finding> {
        if self.sast_queries.is_empty() {
            return Vec::new();
        }

        let text = source.as_str();
        let src_bytes = text.as_bytes();
        let mut parser = Parser::new();
        if parser.set_language(&self.grammar).is_err() {
            return Vec::new();
        }
        let Some(tree) = parser.parse(text, None) else {
            return Vec::new();
        };

        let mut findings = Vec::new();
        let mut cursor = QueryCursor::new();

        for compiled in self.sast_queries.iter() {
            let mut matches = cursor.matches(&compiled.query, tree.root_node(), src_bytes);
            while let Some(m) = matches.next() {
                let Some(capture) = m.captures.first() else {
                    continue;
                };
                let node = capture.node;
                let start = node.start_position();
                let end = node.end_position();
                let start_line = start.row + 1;
                let start_col = start.column + 1;
                let end_line = end.row + 1;
                let end_col = end.column + 1;

                let ast_context = self.classify_scope_at(source, start_line, start_col);
                let adjusted_confidence = (compiled.rule.base_confidence
                    * ast_context.confidence_modifier)
                    .clamp(0.0, 1.0);
                let effective_severity =
                    attenuate_severity(compiled.rule.severity, ast_context.scope);

                let line_snippet = text
                    .lines()
                    .nth(start.row)
                    .map(str::trim)
                    .unwrap_or_default();
                let snippet: String = line_snippet.chars().take(120).collect();

                let id = format!(
                    "{}:{}:{}:{}",
                    compiled.rule.id, source.path, start_line, start_col
                );

                findings.push(Finding {
                    id,
                    rule_id: compiled.rule.id.clone(),
                    title: compiled.rule.title.clone(),
                    description: compiled.rule.description.clone(),
                    layer: AnalysisLayer::Sast,
                    severity: effective_severity,
                    base_severity: compiled.rule.severity,
                    confidence: Confidence::from_score(adjusted_confidence),
                    confidence_score: adjusted_confidence,
                    location: SourceLocation {
                        file_path: source.path.to_string(),
                        start_line,
                        start_column: start_col,
                        end_line,
                        end_column: end_col,
                        git_commit: source.git_commit.as_ref().map(ToString::to_string),
                    },
                    ast_context,
                    normative: compiled.rule.normative.clone(),
                    cvss: compiled.rule.cvss.clone(),
                    correlated_with: Vec::new(),
                    redacted_snippet: snippet,
                });
            }
        }

        findings
    }
}

/// Attenuates effective severity when a finding occurs outside production runtime code.
#[must_use]
pub const fn attenuate_severity(base: Severity, scope: AstScope) -> Severity {
    match scope {
        AstScope::TestCode | AstScope::MockOrFixture => base.downgrade().downgrade(),
        AstScope::CommentOrDoc => base.downgrade(),
        AstScope::ProductionCode | AstScope::Infrastructure | AstScope::Unknown => base,
    }
}

fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "line_comment" | "block_comment" | "comment")
}

fn is_mock_or_fixture_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("mock") || lower.contains("fixture")
}

fn node_name(node: Node<'_>, src: &[u8]) -> Option<String> {
    node.child_by_field_name("name")
        .and_then(|n| n.utf8_text(src).ok())
        .map(ToOwned::to_owned)
}

fn has_rust_test_attr(node: Node<'_>, src: &[u8]) -> bool {
    let mut sibling = node.prev_named_sibling();
    while let Some(prev) = sibling {
        if prev.kind() != "attribute_item" {
            break;
        }
        if let Ok(text) = prev.utf8_text(src) {
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("cfg(test)") || compact == "#[test]" || compact.contains("::test]")
            {
                return true;
            }
        }
        sibling = prev.prev_named_sibling();
    }
    false
}

fn first_non_ws_col(text: &str, row: usize) -> usize {
    text.lines()
        .nth(row)
        .and_then(|line| line.find(|c: char| !c.is_whitespace()))
        .unwrap_or(0)
}
