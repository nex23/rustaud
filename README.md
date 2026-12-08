<div align="center">
  <h1>🦀 Rustaud</h1>
  <p><strong>Unified, context-aware static security analysis engine written in Rust.</strong></p>
  <p>
    Detect leaked secrets, SAST vulnerabilities, and IaC misconfigurations in a single pass—with cross-layer AST context to eliminate alert fatigue.
  </p>

  <p>
    <a href="https://github.com/yourusername/rustaud/actions"><img src="https://img.shields.io/badge/build-passing-brightgreen?style=flat-square" alt="Build Status"></a>
    <a href="https://crates.io/crates/rustaud"><img src="https://img.shields.io/badge/rust-1.82%2B-orange?style=flat-square&logo=rust" alt="Rust Version"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue?style=flat-square" alt="License"></a>
    <a href="#declarative-rule-example"><img src="https://img.shields.io/badge/SARIF-v2.1.0-purple?style=flat-square" alt="SARIF Support"></a>
  </p>
</div>

---

## Why Rustaud?

Modern DevSecOps pipelines suffer from **tool sprawl** and **alert fatigue**. Securing a single repository typically requires chaining multiple slow, isolated tools—such as TruffleHog for secrets, Bandit/Semgrep for SAST, and Checkov for Infrastructure as Code (IaC). Because these tools operate independently without shared context, they repeatedly parse the same files and flood teams with false positives (e.g., flagging mock keys in unit tests as critical leaks).

**Rustaud** solves this by unifying all three security layers into a single, lock-free parallel engine powered by **Rust** and **Tree-sitter**:

* **⚡ Single-Pass Parallel Engine:** Powered by `rayon` and `gix` (gitoxide), Rustaud traverses repositories and full Git commit histories concurrently with zero C-library dependencies.
* **🧠 Cross-Layer Contextual Analysis:** Rustaud parses code into Abstract Syntax Trees (AST) to correlate findings across secrets, source code, and infrastructure. It automatically suppresses or downgrades test-suite mocks while escalating real attack vectors (e.g., an exposed secret + unauthenticated endpoint + privileged container).
* **📋 Compliance-First Reporting:** Every rule maps directly to **CWE**, **OWASP ASVS**, and **ISO/IEC 27002:2022** controls, exporting natively to **SARIF v2.1.0** for seamless GitHub Code Scanning integration.

---

## Architecture Overview

Rustaud processes repositories through a unified 4-stage pipeline:

```text
[ Repository & Git History (gix + ignore + rayon) ]
                         │
                         ▼
       ┌───────────────────────────────────┐
       │      Unified Detection Engine     │
       ├─────────────────┬─────────────────┤
       │ Secrets Engine  │   AST Engine    │
       │ (Aho-Corasick + │  (Tree-sitter)  │
       │ Shannon Entropy)│  SAST  │  IaC   │
       └────────┬────────┴────────┬────────┘
                │                 │
                └────────┬────────┘
                         ▼
       [ Cross-Layer Context Correlator ]
       (False-Positive Filtering & Risk Scoring)
                         │
                         ▼
       [ SARIF v2.1.0 │ JSON Metrics │ CLI ]
```

### Workspace Crates

* `rustaud-core`: Domain models (`Finding`, `Severity`, `ContextNode`, `ComplianceMapping`), analyzer traits, and the cross-layer correlation engine.
* `rustaud-ingest`: Parallel filesystem walker (`ignore` + `rayon`) and pure-Rust Git commit/diff scanner (`gix`).
* `rustaud-secrets`: Hybrid secret detector combining precompiled automata (`aho-corasick`), regex patterns, Shannon entropy, and AST scope validation.
* `rustaud-ast`: Multi-language Tree-sitter wrapper supporting SAST (Python, JS/TS) and IaC (Dockerfile, YAML/Kubernetes).
* `rustaud-rules`: Declarative YAML/TOML rule loader and schema validator.
* `rustaud-report`: Output formatters for CLI, SARIF v2.1.0, and structured JSON benchmarks.
* `rustaud-cli`: Command-line interface built with `clap`.

---

## Quick Start

### Installation

**From source (Cargo):**
```bash
git clone [https://github.com/yourusername/rustaud.git](https://github.com/yourusername/rustaud.git)
cd rustaud
cargo install --path crates/rustaud-cli
```

*(Pre-compiled binaries for Linux, macOS, and Windows will be available on the [Releases](https://github.com/yourusername/rustaud/releases) page.)*

### Basic Usage

**Scan a local repository (working tree + Git history):**
```bash
rustaud scan .
```

**Scan only staged changes (ideal for pre-commit hooks):**
```bash
rustaud scan --staged
```

**Export findings in SARIF format for GitHub Security:**
```bash
rustaud scan . --format sarif --output rustaud-results.sarif
```

**Run with custom declarative rules and strict severity threshold:**
```bash
rustaud scan ./my-service --rules ./custom-rules --fail-on high
```

---

## GitHub Actions Integration

Add Rustaud to your CI/CD workflow to automatically upload security findings to the **GitHub Security** tab:

```yaml
name: Rustaud Security Audit

on:
  push:
    branches: [ main ]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  rustaud-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
        with:
          fetch-depth: 0 # Required for full Git history secret scanning

      - name: Run Rustaud
        run: |
          rustaud scan . --format sarif --output results.sarif

      - name: Upload SARIF file
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## Declarative Rule Example

Rules in Rustaud are defined declaratively in YAML—no recompilation required—and include built-in AST context filters and compliance mappings:

```yaml
id: RUSTAUD-SEC-001
name: Hardcoded AWS Secret Access Key
category: secrets
severity: critical
cwe: CWE-798
compliance:
  iso27002: "8.25"
  owasp_asvs: "V2.10.4"
detection:
  pattern: '(?i)aws_secret_access_key\s*[:=]\s*["'']([A-Za-z0-9/+=]{40})["'']'
  min_entropy: 4.5
context_filter:
  ignore_scopes:
    - test_suite
    - mock_definition
    - documentation_comment
remediation: "Revoke the exposed key immediately in AWS IAM and inject credentials via environment variables or a secrets manager."
```

---

## Roadmap

- [x] **Phase 1:** Core workspace architecture (`ADR-001`) and parallel repository/Git ingestion (`gix` + `rayon`).
- [ ] **Phase 2:** Hybrid secret detection engine with AST scope filtering (`test_suite` / `mock` suppression).
- [ ] **Phase 3:** Tree-sitter SAST ruleset (Python, JavaScript/TypeScript) and IaC ruleset (Dockerfile, Kubernetes YAML).
- [ ] **Phase 4:** Cross-layer risk correlation engine and ISO/IEC 27002:2022 / OWASP ASVS compliance reporting.
- [ ] **Phase 5:** Reproducible benchmark suite comparing precision, recall, F1-score, and execution latency against legacy tools.

---

## Academic Background

Rustaud was conceived as part of a Master's research project in **Cybersecurity and Cyberdefense**, investigating how context-aware static analysis in memory-safe systems languages can reduce alert fatigue and strengthen *Shift-Left* software supply chain defenses.

---

## Contributing

Contributions are welcome! Please read `AGENTS.md` and `docs/adr/ADR-001-core-architecture.md` before submitting pull requests to ensure alignment with the workspace architecture and testing standards.

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
