<div align="center">
  <img src="assets/logo.svg" alt="riffty logo" width="96" height="96" />
  <h1><code>riffty</code> (<code>rfft</code>)</h1>
  <p><strong>Deterministic Code Verification &amp; Remediation Engine for Python, JS/TS, and Java.</strong></p>
  <p>AI proposes changes; <code>riffty</code> deterministically verifies, surgically fixes, and mathematically proves the impact.</p>

  <p>
    <a href="https://github.com/riffty-sh/riffty/actions/workflows/ci.yml"><img src="https://github.com/riffty-sh/riffty/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/riffty-sh/riffty/releases"><img src="https://img.shields.io/github/v/release/riffty-sh/riffty" alt="Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
    <img src="https://img.shields.io/badge/rust-1.85%2B-orange.svg" alt="Rust 1.85+" />
    <img src="https://img.shields.io/badge/architecture-hexagonal-7c3aed.svg" alt="Hexagonal Architecture" />
  </p>
</div>

---

## One Category: Deterministic Verification & Surgical Remediation

`riffty` is a **fail-closed verification and remediation engine** written in Rust. It analyzes **Python, JavaScript/TypeScript, and Java** repositories, applies byte-offset fixes **only when semantic safety is proven** (falling back to `ManualOnly` otherwise), and attaches reproducible evidence:

1. **Fail-Closed Semantic Remediation (`riffty check`)** — Pure-Rust Tier 1+2 analysis for Python (`ruff-ast` + `ty`) and JS/TS (`oxc` + `tsrs`), plus Tier 1 (`tree-sitter-java`) and lazily hydrated Tier 2 (`jlink` JDK 25 + Leyden AOT + `javac` `Trees` / Error Prone / Picnic) for Java.
2. **Deterministic Bug & Contract Proof (`riffty verify`, `riffty contract`)** — 5-gate Anti-Potemkin bug verification (`FAIL -> riffty --fix -> PASS`) and `riffty-contract/v1` component validation.
3. **Empirical A/B & FinOps Impact (`riffty ab` / `riffty-ab`, `riffty efficiency`)** — Alternating `AB/BA` crossover statistics with Student-t 95% CI, SHA-256 attestations, and modeled infrastructure cost analysis (`CoreOnly` or Prometheus/K8s/OpenCost `Connected`). `riffty ab` is the unified entry point delegating to `riffty-ab`.
4. **Native Agent Governance (`riffty mcp`)** — Stdio MCP server exposing `riffty_review_changes` for AI coding agents without recursive LLM wrapping.

---

## Installation

### Pre-Compiled Binaries (Zero Rust Toolchain Required)

**macOS & Linux (Shell Installer):**
```bash
curl -LsSf https://github.com/riffty-sh/riffty/releases/latest/download/riffty-installer.sh | sh
```

**Homebrew (macOS & Linux — installs `riffty`, `rfft`, `riffty-ab`):**
```bash
brew install riffty-sh/tap/riffty
```

**Windows (PowerShell):**
```powershell
powershell -ExecutionPolicy ByPass -c "irm https://github.com/riffty-sh/riffty/releases/latest/download/riffty-installer.ps1 | iex"
```

**From Source (Cargo):**
```bash
cargo install --git https://github.com/riffty-sh/riffty --tag v0.4.3 riffty_cli riffty_ab # x-release-please-version
```

---

## Quick Start

```bash
# 1. Inspect workspace and Python / JS/TS / Java Tier 2 readiness
riffty doctor

# 2. Dry-run audit (prints unified diffs, modifies 0 files)
riffty check --fix --dry-run --summary path/to/repo

# 3. Apply fail-closed Tier 2 fixes
riffty check --require-tier2 --fix path/to/repo

# 4. Freeze legacy violations and fail CI only on new regressions
riffty check --update-baseline --baseline .riffty-baseline.json path/to/repo
riffty check --baseline .riffty-baseline.json path/to/repo

# 5. Pre-hydrate offline Java Tier 2 runtime sidecar
riffty runtime install java-tier2
riffty runtime status

# 6. Empirical AB/BA comparison (`riffty ab` delegates to `riffty-ab`) & FinOps efficiency analysis
riffty ab compare-metrics --input metrics_input.json --out-json ab_report.json --out-md ab_report.md
riffty efficiency analyze --baseline metrics.json --pricing aws-us-east-1 --format markdown

# 7. Deterministic 5-gate bug verification & component contract check
riffty verify --repo path/to/repo --target src/main/App.java --symbol parse --rule-id JAVA-YAML-LOCALE-UPPER-001 --repro-cmd "<failing repro>" --restore --format json
riffty contract check --level 4 .
riffty contract schema

# 8. Launch the stdio MCP reviewer server
riffty mcp
```

---

## Workspace Layout

```text
riffty/
├── Cargo.toml                        # Workspace manifest & shared SemVer metadata
├── deny.toml                         # 3-tier fail-closed Rust license policy
├── crates/
│   ├── riffty_core/                  # Pure Remediation Domain Core
│   ├── riffty_infra_core/            # Pure Infra Efficiency & Cost Core
│   ├── riffty_ab_core/               # Pure AB/BA statistical engine & SHA-256 attestation
│   ├── riffty_verify/                # 5-gate Anti-Potemkin issue verifier
│   ├── riffty_contract/              # Versioned riffty-contract/v1 validator
│   ├── riffty_pipeline/              # Conflict resolver & bounded fixpoint loop
│   ├── riffty_rules_builtin/         # Native Rust BugCheckers
│   └── adapters/                     # Hexagonal adapters (ruff, ty, java, oxc, tsrs, ast-grep, refaster, plugin, infra, fs)
├── plugins/riffty-java/              # Bundled JDK 25 / Leyden AOT / javac Trees / Error Prone / Picnic runner
├── apps/
│   ├── riffty_cli/                   # Canonical CLI (`riffty` / `rfft`)
│   ├── riffty_ab/                    # Empirical AB/BA runner & `compare-metrics` (invoked via `riffty ab` or `riffty-ab`)
│   └── riffty_mcp/                   # Stdio MCP server (`riffty_review_changes`)
└── tests/conformance/                # Adapter contract tests & golden fixtures
```

## Verification Gates

```bash
cargo fmt --all -- --check
RUSTFLAGS="-D warnings" cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

External benchmarks, custom Refaster rule packs, and independently reviewed verification reports live in [`riffty-sh/riffty-assets`](https://github.com/riffty-sh/riffty-assets). See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md) for governance and disclosure policies.

## License

Starting with new versions (following `v0.4.2`), `riffty` is licensed under the [Apache License, Version 2.0](LICENSE) (see [NOTICE](NOTICE)). Previously released versions remain available under their original MIT License.
