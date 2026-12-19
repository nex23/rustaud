//! Criterion microbenchmarks for `rustaud-secrets` lexical, entropy, and ID hot paths.
#![allow(missing_docs)]

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use regex::Regex;
use rustaud_core::{
    AstContext, AstScope, ContextProvider, NormativeMapping, Scanner, Severity, SourceFile,
};
use rustaud_secrets::{SecretRule, SecretScanner, compute_finding_id, shannon_entropy};

struct ProdContext;

impl ContextProvider for ProdContext {
    fn context_at(&self, _source: &SourceFile, _line: usize) -> AstContext {
        AstContext::for_scope(AstScope::ProductionCode, "rust")
    }
}

fn bench_shannon_entropy(c: &mut Criterion) {
    let s20 = "AKIAIOSFODNN7EXAMPLE";
    let s64 = "AKIAIOSFODNN7EXAMPLE0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH";
    let s256 = s64.repeat(4);

    let mut group = c.benchmark_group("shannon_entropy");
    group.bench_function("20_bytes", |b| b.iter(|| shannon_entropy(black_box(s20))));
    group.bench_function("64_bytes", |b| b.iter(|| shannon_entropy(black_box(s64))));
    group.bench_function("256_bytes", |b| {
        b.iter(|| shannon_entropy(black_box(&s256)))
    });
    group.finish();
}

fn bench_compute_finding_id(c: &mut Criterion) {
    c.bench_function("compute_finding_id_sha256", |b| {
        b.iter(|| {
            compute_finding_id(
                black_box("SEC-001"),
                black_box("src/config.rs"),
                black_box(42),
                black_box(16),
                black_box(None),
                black_box("AKIAIOSFODNN7EXAMPLE"),
            )
        })
    });
}

fn bench_secret_scanner_file(c: &mut Criterion) {
    let rule = SecretRule {
        id: "SEC-001".to_owned(),
        title: "AWS Access Key ID".to_owned(),
        description: "Benchmark rule".to_owned(),
        severity: Severity::High,
        base_confidence: 0.85,
        prefixes: vec!["AKIA".to_owned(), "ASIA".to_owned()],
        pattern: Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
            .unwrap_or_else(|err| panic!("valid benchmark regex: {err}")),
        min_entropy: 3.5,
        downgrade_in_scopes: vec![
            AstScope::TestCode,
            AstScope::MockOrFixture,
            AstScope::CommentOrDoc,
        ],
        normative: NormativeMapping::default(),
        cvss: None,
    };
    let scanner = SecretScanner::new(vec![rule])
        .unwrap_or_else(|err| panic!("valid benchmark scanner: {err}"));

    let mut content = String::new();
    for i in 0..100 {
        content.push_str(&format!("let value_{i} = \"ordinary_config_entry_{i}\";\n"));
    }
    content.push_str("let key = \"AKIAIOSFODNN7EXAMPLE\";\n");
    let source = SourceFile::from_working_tree("src/config.rs", content);
    let ctx = ProdContext;

    c.bench_function("secret_scanner_101_lines", |b| {
        b.iter(|| scanner.scan(black_box(&source), black_box(&ctx)))
    });
}

criterion_group!(
    benches,
    bench_shannon_entropy,
    bench_compute_finding_id,
    bench_secret_scanner_file
);
criterion_main!(benches);
