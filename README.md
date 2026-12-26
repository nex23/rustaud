<div align="center">
  <img src="assets/logo_rustaud.jpeg" alt="rustaud logo" width="200" />
  <h1>Rustaud</h1>
  <p><strong>Unified, context-aware static security analysis engine written in Rust.</strong></p>
  <p>
    Detect leaked secrets, SAST vulnerabilities, and IaC misconfigurations in a single pass—using AST context to eliminate alert fatigue.
  </p>

  <p>
    <a href="https://github.com/yourusername/rustaud/actions"><img src="https://img.shields.io/badge/build-passing-brightgreen?style=flat-square" alt="Build Status"></a>
    <a href="https://crates.io/crates/rustaud"><img src="https://img.shields.io/badge/rust-1.82%2B-orange?style=flat-square&logo=rust" alt="Rust Version"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT%2FApache--2.0-blue?style=flat-square" alt="License"></a>
    <a href="#github-actions-integration"><img src="https://img.shields.io/badge/SARIF-v2.1.0-purple?style=flat-square" alt="SARIF Support"></a>
  </p>
</div>

---

## Why Rustaud?

Modern DevSecOps pipelines suffer from **tool sprawl** and **alert fatigue**. Securing a single repository typically requires chaining multiple isolated tools—such as TruffleHog for secrets, Bandit/Semgrep for SAST, and Checkov for Infrastructure as Code (IaC). Because these tools operate without shared context, they repeatedly parse the same files and flood teams with false positives (e.g., flagging mock keys in unit tests as critical leaks).

**Rustaud** unifies all three security layers into a single, lock-free parallel engine powered by **Rust** and **Tree-sitter**:

* **⚡ Single-Pass Parallel Engine:** Built on `rayon` and `gix` (gitoxide), Rustaud traverses repositories and full Git commit histories concurrently with zero C-library dependencies.
* **🧠 Cross-Layer Contextual Analysis:** Parses code into Abstract Syntax Trees (AST) to correlate findings across secrets, source code, and infrastructure. Automatically suppresses test-suite mocks while escalating compound attack vectors (e.g., an exposed secret + unauthenticated endpoint + privileged container).
* **📋 Compliance-First Reporting:** Every rule maps directly to **CWE**, **OWASP ASVS**, and **ISO/IEC 27002:2022** controls, exporting natively to **SARIF v2.1.0** for GitHub Code Scanning.

---

## Quick Start

## Installation

### 1. One-line install (no Rust required)

**Linux (`x86_64`):**

```bash
curl -fsSL https://raw.githubusercontent.com/nex23/rustaud/main/scripts/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/nex23/rustaud/main/scripts/install.ps1 | iex
```

> **Optional:** Pin a specific version with `RUSTAUD_VERSION=v0.1.0` (Linux) or `$env:RUSTAUD_VERSION="v0.1.0"` (Windows).

### 2. Manual download (no Rust required)

Download the pre-built archive for your platform (`tar.gz` for Linux, `zip` for Windows) and verify its checksum with `SHA256SUMS.txt` from the [GitHub Releases](https://github.com/nex23/rustaud/releases) page.

### 3. From source / Cargo

```bash
cargo install --git https://github.com/nex23/rustaud.git rustaud-cli
```

### Usage

```bash
# Scan a local repository (working tree + Git history)
rustaud scan .

# Scan only staged changes (ideal for pre-commit hooks)
rustaud scan --staged

# Export findings in SARIF format for GitHub Security
rustaud scan . --format sarif --output rustaud-results.sarif

# Run with custom rules and fail CI on high/critical findings
rustaud scan ./my-service --rules ./custom-rules --fail-on high
```

---

### Demo: Contextual Attenuation & Cross-Layer Correlation

<p align="center">
  <img src="assets/demo-output.jpeg" alt="rustaud Ubuntu terminal demo showing AST attenuation and cross-layer correlation" width="850" />
</p>


---

## GitHub Actions Integration

Integrate Rustaud into your CI/CD workflow to surface findings directly in the **GitHub Security** tab:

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
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run Rustaud
        run: rustaud scan . --format sarif --output results.sarif

      - name: Upload SARIF report
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

---

## Declarative Rules

Rules are defined in YAML without recompilation, combining pattern matching, entropy thresholds, AST scope filters, and compliance mappings:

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
remediation: "Revoke the exposed key in AWS IAM and inject credentials via environment variables or a secrets manager."
```

---

## Roadmap

- [x] Core workspace architecture and parallel repository/Git ingestion (`gix` + `rayon`).
- [x] Hybrid secret detection engine with AST scope filtering (`test_suite` / `mock` suppression).
- [x] Tree-sitter SAST ruleset (Rust, Python, JavaScript/TypeScript) and IaC ruleset (Dockerfile, Kubernetes YAML).
- [x] Cross-layer risk correlation engine and ISO/IEC 27002:2022 / OWASP ASVS compliance reporting.
- [ ] Reproducible benchmark suite evaluating precision, recall, F1-score, and latency **against legacy scanners** (TruffleHog, Bandit, Checkov) on real-world repositories. *(Synthetic harness completed in `eval/evaluate.py`.)*
- [ ] Expanded rule coverage (Terraform, GitHub Actions, SQLi/weak-crypto SAST rules, additional secret providers).
- [ ] Inline suppressions (`// rustaud:ignore`) and `.rustaudignore` baseline configuration.
- [x] Pre-built release binaries (Linux & Windows) and automated GitHub Releases with `SHA256SUMS.txt`.
- [ ] Reusable GitHub Action for frictionless CI/CD adoption.

---

## Status & Current Release (`v0.1.1`)

`rustaud` is currently at **`v0.1.1`** with all three analysis planes active, a working cross-layer correlation engine, and **pre-built binaries** for Linux and Windows (no Rust toolchain required):

- **Secrets:** `SEC-001` (AWS Access Key ID), `SEC-002` (GitHub PAT) with Shannon entropy and mandatory redaction (`AKIA****MPLE`).
- **SAST (`tree-sitter`):** `SAST-001` (Unsafe OS Command Execution), `SAST-002` (Dangerous `eval`/`exec`) across Rust, Python, and JavaScript.
- **IaC:** `IAC-001` (Dockerfile missing non-root `USER`), `IAC-002` (Kubernetes `privileged: true`).
- **Reporting:** Console text, **SARIF v2.1.0**, and structured **JSON** for experimental metrics.
- **Distribution:** Automated GitHub Releases (`x86_64-unknown-linux-gnu` `.tar.gz`, `x86_64-pc-windows-msvc` `.zip`, `SHA256SUMS.txt`), one-line installers (`scripts/install.sh`, `scripts/install.ps1`), and `cargo install --git`.

## Usage

### 1. Install the Pre-built Binary

**Linux (`x86_64`):**

```bash
curl -fsSL https://raw.githubusercontent.com/nex23/rustaud/main/scripts/install.sh | sh
rustaud --version
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/nex23/rustaud/main/scripts/install.ps1 | iex
rustaud.exe --version
```

*(Alternatively, download the archive directly from [GitHub Releases](https://github.com/nex23/rustaud/releases/tag/v0.1.1), verify it against `SHA256SUMS.txt`, extract the binary, and keep the bundled `rules/` directory handy.)*

### 2. Run Scans with the Binary

```bash
# Scan working tree (fast, skip Git history)
rustaud scan <path> --no-git

# Point to an explicit rules directory (e.g., extracted from the release archive)
rustaud scan <path> --rules ./rules --no-git

# Export SARIF v2.1.0 or structured JSON for experimental metrics
rustaud scan <path> --format sarif
rustaud scan <path> --format json

# Limit Git history depth (default scans HEAD + working tree)
rustaud scan <path> --max-commits 50
```

> **Windows:** Replace `rustaud` with `rustaud.exe` if running outside a restarted terminal.
> **Exit codes:** Returns `0` when no `High`/`Critical` findings are emitted, and `1` when at least one `High`/`Critical` finding is detected (ready for CI/CD Shift-Left gating).

### 3. Run from Source (Contributors / Rust Users)

```bash
cargo run -p rustaud-cli -- scan <path> --no-git
cargo run -p rustaud-cli -- scan <path> --format sarif
```

---

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for workspace layout, development setup, and pull request guidelines.

## License

Dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
