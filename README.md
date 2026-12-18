<div align="center">
  <img src="assets/logo.svg" alt="riffty logo" width="96" height="96" />
  <h1><code>riffty</code> (<code>rfft</code>)</h1>
  <p><strong>Deterministic Code Verification &amp; Remediation Engine for Python, JS/TS, Java, and Rust.</strong></p>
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

`riffty` is a **fail-closed verification and remediation engine** written in Rust. It analyzes **Python, JavaScript/TypeScript, Java, and Rust** repositories, applies byte-offset fixes **only when semantic safety is proven** (falling back to `ManualOnly` otherwise), and attaches reproducible evidence:

1. **Fail-Closed Semantic Remediation (`riffty check`)** — Pure-Rust Tier 1+2 analysis for Python (`ruff-ast` + `ty`) and JS/TS (`oxc` + `tsrs`), pure-Rust Tier 1 (`tree-sitter-rust`, `RS-001`..`RS-010`) for Rust, plus Tier 1 (`tree-sitter-java`) and lazily hydrated Tier 2 (`jlink` JDK 25 + Leyden AOT + `javac` `Trees` / Error Prone / Picnic) for Java.
2. **Deterministic Bug & Contract Proof (`riffty verify`, `riffty contract`)** — 5-gate Anti-Potemkin bug verification (`FAIL -> riffty --fix -> PASS`) and `riffty-contract/v1` component validation.
3. **Empirical A/B & FinOps Impact (`riffty ab` / `riffty-ab`, `riffty efficiency`)** — Alternating `AB/BA` crossover statistics with Student-t 95% CI, SHA-256 attestations, and modeled infrastructure cost analysis (`CoreOnly` or Prometheus/K8s/OpenCost `Connected`). `riffty ab` is the unified entry point delegating to `riffty-ab`.
4. **Native Agent Governance (`riffty mcp` & `riffty init --ai`)** — Stdio MCP server exposing `riffty_review_changes`, read-only `riffty_check`, read-only `riffty_doctor`, and `riffty_review_capabilities`, plus a bundled portable Agent Skill ([`skills/riffty-fix/SKILL.md`](skills/riffty-fix/SKILL.md)).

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
# 1. Inspect workspace and Python / JS/TS / Java / Rust readiness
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

# 8. Bootstrap AI agent config in any repo (`.mcp.json` + `AGENTS.md` / `CLAUDE.md`)
riffty init --ai .

# 9. Launch the stdio MCP server
riffty mcp
```

---

## Using `riffty` with AI Coding Agents

`riffty` is designed so any developer—and any AI coding agent (Antigravity, Claude Code, Cursor, Codex, Windsurf, Cline)—can work together on a repository with zero insider context.

### 3-Layer Setup

| Layer | Distribution | What the user does |
| :--- | :--- | :--- |
| **Binary + MCP** | `brew install riffty-sh/tap/riffty` (or shell/PowerShell installer) | Installs `riffty` + `riffty mcp` |
| **Skill (`SKILL.md`)** | Bundled in this repo ([`skills/riffty-fix/SKILL.md`](skills/riffty-fix/SKILL.md)) or a `riffty` plugin | Installs the skill/plugin once (works across Antigravity, Claude Code, Cursor, Codex) |
| **Repo-level rule** | Optional `riffty init --ai` command | Generates `.mcp.json` + a short `AGENTS.md` / `CLAUDE.md` snippet in their repo |

### MCP Configuration (`.mcp.json`)

Running `riffty init --ai .` creates (or safely merges) `.mcp.json` and appends a delimited `riffty` section to `AGENTS.md` (and `CLAUDE.md` if present):

```json
{
  "mcpServers": {
    "riffty": {
      "command": "riffty",
      "args": ["mcp"]
    }
  }
}
```

### MCP vs. CLI Security & Tool Boundary

`riffty mcp` intentionally exposes a **small, structured-JSON surface** instead of mirroring the entire CLI:

- **Exposed via MCP (`riffty mcp`):**
  - `riffty_doctor` (**read-only**) — inspects workspace root and Python/Java/JS-TS/Rust readiness (zero Node.js/build-tool execution).
  - `riffty_check` (**read-only / dry-run**) — returns structured JSON diagnostics, applicability counts (`Safe`/`Unsafe`/`ManualOnly`), and unified diff previews without modifying files on disk.
  - `riffty_review_changes` — reviews git diffs (`unstaged`, `staged`, `branch_diff`) and optionally auto-heals `Safe` fixes.
  - `riffty_review_capabilities` (**read-only**) — reports Layer 1/Layer 2 review capabilities.
- **Kept in Terminal CLI (guided by [`skills/riffty-fix/SKILL.md`](skills/riffty-fix/SKILL.md)):**
  - `riffty check --fix` — mutates files transparently in the user's terminal.
  - `riffty verify --repro-cmd "<cmd>"` — executes arbitrary reproduction commands behind the host IDE's shell-approval guardrail.
  - `riffty ab` / `riffty efficiency` — heavy statistical and FinOps workflows.

### Standard AI + `riffty` Workflow (For Developers & AI Reading This Repo)

1. **Diagnose first (read-only):** Run `riffty doctor` (or MCP `riffty_doctor`) and `riffty check --fix --dry-run --summary .` (or MCP `riffty_check`).
2. **Deterministic before generative:** Run `riffty check --fix <path>` in the terminal so `riffty` applies all provably `Safe` byte-offset fixes without burning LLM tokens.
3. **Solve `ManualOnly` & gate edits:** Have the AI resolve remaining `ManualOnly` diagnostics or complex bugs, calling `riffty_review_changes` after edits to catch regressions.
4. **Prove & lock in CI:** Run `riffty verify` (`FAIL -> fix -> PASS`) + the repo's test suite, and optionally freeze legacy warnings with `riffty check --update-baseline --baseline .riffty-baseline.json .`.

---

## Authoring & Proposing Custom Rules

You do not need to write Rust to add a new rule—author a declarative **Refaster YAML** rule pack (or ask your AI coding agent, using [`skills/riffty-fix/SKILL.md`](skills/riffty-fix/SKILL.md), to generate one directly from a bug you just fixed: *"Turn this bug fix into a validated `riffty` Refaster YAML rule"*).

### Examples (Python, JS/TS, and Java)

```yaml
# my_rules.yml
rules:
  # Python example
  - id: PY-REF-YAML-SAFE-LOAD
    name: yaml-unsafe-load
    language: python
    severity: error
    applicability: safe
    message: "Use yaml.safe_load($X) instead of unsafe yaml.load($X)"
    pattern: "yaml.load($X)"
    replace: "yaml.safe_load($X)"

  # JS/TS example
  - id: JSTS-REF-NAN
    name: nan-equality
    language: jsts
    severity: error
    applicability: safe
    message: "Use Number.isNaN($X) instead of direct NaN comparison"
    pattern: "$X === NaN"
    replace: "Number.isNaN($X)"

  # Java example
  - id: JAVA-REF-LOCALE-LOWER
    name: locale-sensitive-lowercase
    language: java
    severity: warning
    applicability: safe
    message: "Pass Locale.ROOT to toLowerCase() to avoid Turkish-locale bugs"
    pattern: "$X.toLowerCase()"
    replace: "$X.toLowerCase(java.util.Locale.ROOT)"
```

```bash
# 1. Validate schema, duplicates, conflicts, and facet attributes
riffty rules validate --strict-unique my_rules.yml

# 2. Query compiled rule packs by workspace manifests or composable facets
riffty rules query riffty-rules.db --language rust --intent security --confidence high --json

# 3. Dry-run on a repository (modifies 0 files)
riffty check --rules my_rules.yml --fix --dry-run --summary path/to/repo

# 4. Prove the rule fixes a real bug (FAIL -> fix -> PASS)
riffty verify --repo path/to/repo --target src/app.ts --symbol isBad \
  --rule-id JSTS-REF-NAN --repro-cmd "<failing test command>" --restore --format json
```

- **Use locally:** add `rules = "my_rules.yml"` to `riffty.toml` so `riffty check` and `riffty mcp` load it automatically.
- **Contribute upstream:** open a PR with your YAML rule + reproduction test to [`riffty-sh/riffty-assets`](https://github.com/riffty-sh/riffty-assets) (reusable/ecosystem rule packs) or `crates/riffty_rules_builtin/` (native Rust built-in rules).

---

## Workspace Layout

```text
riffty/
├── Cargo.toml                        # Workspace manifest & shared SemVer metadata
├── deny.toml                         # 3-tier fail-closed Rust license policy
├── skills/
│   └── riffty-fix/SKILL.md           # Portable Agent Skill for AI coding agents
├── crates/
│   ├── riffty_core/                  # Pure Remediation Domain Core
│   ├── riffty_infra_core/            # Pure Infra Efficiency & Cost Core
│   ├── riffty_ab_core/               # Pure AB/BA statistical engine & SHA-256 attestation
│   ├── riffty_verify/                # 5-gate Anti-Potemkin issue verifier
│   ├── riffty_contract/              # Versioned riffty-contract/v1 validator
│   ├── riffty_pipeline/              # Conflict resolver & bounded fixpoint loop
│   ├── riffty_rules_builtin/         # Native Rust BugCheckers
│   └── adapters/                     # Hexagonal adapters (ruff, ty, java, oxc, tsrs, rust, ast-grep, refaster, plugin, infra, fs)
├── plugins/riffty-java/              # Bundled JDK 25 / Leyden AOT / javac Trees / Error Prone / Picnic runner
├── apps/
│   ├── riffty_cli/                   # Canonical CLI (`riffty` / `rfft`)
│   ├── riffty_ab/                    # Empirical AB/BA runner & `compare-metrics` (invoked via `riffty ab` or `riffty-ab`)
│   └── riffty_mcp/                   # Stdio MCP server (`riffty_doctor`, `riffty_check`, `riffty_review_changes`, `riffty_review_capabilities`)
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
