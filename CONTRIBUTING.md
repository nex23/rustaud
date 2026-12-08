# Contributing to Rustaud

Thank you for your interest in contributing to **Rustaud**! Whether you are fixing a bug, adding a new security detection rule, improving Tree-sitter AST queries, or optimizing parallel performance, your contributions are welcome.

---

## Workspace Architecture

Rustaud is organized as a modular Cargo workspace to keep detection engines, ingestion, and reporting decoupled:

```text
rustaud/
├── crates/
│   ├── rustaud-core/      # Domain models (Finding, ContextNode), traits, and cross-layer correlator
│   ├── rustaud-ingest/    # Parallel filesystem walker (ignore + rayon) and Git scanner (gix)
│   ├── rustaud-secrets/   # Hybrid secret detector (Aho-Corasick, regex, Shannon entropy, AST filter)
│   ├── rustaud-ast/       # Tree-sitter wrappers for SAST (Python, JS/TS) and IaC (Dockerfile, YAML)
│   ├── rustaud-rules/     # Declarative YAML/TOML rule parser and schema validator
│   ├── rustaud-report/    # SARIF v2.1.0, JSON metrics, and CLI formatters
│   └── rustaud-cli/       # CLI entrypoint (clap)
├── rules/                 # Built-in declarative security rulesets
├── docs/adr/              # Architecture Decision Records
└── benches/               # Criterion performance and accuracy benchmarks
```

For deeper architectural rationale, review `docs/adr/ADR-001-core-architecture.md`.

---

## Development Setup

### Prerequisites
* **Rust Toolchain:** Stable `1.82+` (`rustup update stable`)
* **Components:** `clippy` and `rustfmt` (`rustup component add clippy rustfmt`)

### Building & Testing

```bash
# Clone your fork
git clone [https://github.com/yourusername/rustaud.git](https://github.com/yourusername/rustaud.git)
cd rustaud

# Build the entire workspace
cargo build --workspace

# Run all unit and integration tests
cargo test --workspace

# Run benchmarks (optional)
cargo bench --workspace
```

---

## Code Quality & Standards

All pull requests must pass CI checks before merging:

1. **Formatting & Linting:**
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   ```
2. **Error Handling:**
   * Do **not** use `.unwrap()` or `.expect()` in library crates (`rustaud-core`, `rustaud-ingest`, etc.). Propagate errors cleanly using `thiserror`.
   * `.unwrap()` is only permitted inside `#[cfg(test)]` modules.
3. **Zero C-Dependencies:**
   * Keep the build pure Rust (`gix` instead of `git2`, `rustls` instead of OpenSSL) so cross-compilation and static binaries remain reproducible.
4. **Testing New Rules:**
   * Every new detection rule added under `rules/` must include both **true-positive** (vulnerable/leaked sample) and **false-positive** (safe/mock/test-suite sample) test fixtures.

---

## Adding a New Security Rule

You do not need to modify Rust source code to contribute new detection rules:

1. Create or edit a YAML file in `rules/<category>/` (`secrets`, `sast`, or `iac`).
2. Ensure the rule includes valid `cwe`, `iso27002`, and `owasp_asvs` metadata fields.
3. Define `context_filter.ignore_scopes` where applicable to prevent alert fatigue in test suites.
4. Run `cargo test -p rustaud-rules` to validate the rule schema and test fixtures.

---

## Pull Request Workflow

1. **Fork** the repository and create your branch from `develop`:
   ```bash
   git checkout develop
   git pull origin develop
   git checkout -b feat/your-feature-name
   ```
2. Follow **Conventional Commits** for clear changelog generation:
   * `feat(secrets): add Stripe live key detector with test-scope suppression`
   * `fix(ast): handle multiline strings in Python SAST queries`
   * `perf(ingest): avoid extra string allocation during diff traversal`
   * `docs: update SARIF integration guide`
3. Ensure `cargo test --workspace` and `cargo clippy` pass locally.
4. Open a **Pull Request** targeting the `develop` branch with a clear description of the problem solved and any benchmark or accuracy impact.

---

## Reporting Security Vulnerabilities

If you discover a security vulnerability within Rustaud itself, please **do not** open a public issue. Report it privately via GitHub Security Advisories (`Security > Advisories > Report a vulnerability`).
