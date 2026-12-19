//! Criterion microbenchmarks for `rustaud-core` hot paths.
#![allow(missing_docs)]

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use rustaud_core::{Confidence, redact_secret};

fn bench_redact_secret(c: &mut Criterion) {
    c.bench_function("redact_secret_aws_key", |b| {
        b.iter(|| redact_secret(black_box("AKIAIOSFODNN7EXAMPLE")))
    });
}

fn bench_confidence_bucket(c: &mut Criterion) {
    c.bench_function("confidence_from_score", |b| {
        b.iter(|| Confidence::from_score(black_box(0.82)))
    });
}

criterion_group!(benches, bench_redact_secret, bench_confidence_bucket);
criterion_main!(benches);
