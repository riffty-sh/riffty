---
name: riffty-fix
description: Deterministic verification and surgical remediation workflow using `riffty` core for Python, JS/TS, and Java repositories. Use whenever fixing bugs, auditing a repository, or gating AI-authored code changes with `riffty` (CLI and MCP).
---

# `riffty-fix` — Deterministic Remediation Playbook for AI Agents

Use `riffty` as your **deterministic verification and surgical remediation engine** on Python, JavaScript/TypeScript, and Java repositories.

**Core division of labor:**
- **AI proposes, explains, and solves complex / `ManualOnly` logic bugs.**
- **`riffty` deterministically scans, applies provably `Safe` byte-offset fixes, and proves that changes are regression-free.**

---

## Tool Boundary (Read-Only MCP vs. Terminal CLI)

| Surface | Tools / Commands | Side Effects | When to Use |
| :--- | :--- | :--- | :--- |
| **MCP (`riffty mcp`)** | `riffty_doctor` | Read-only | Inspect workspace root and Python/Java/JS-TS Tier 2 readiness. |
| **MCP (`riffty mcp`)** | `riffty_check` | Read-only (dry-run) | Audit files/directories and get structured JSON diagnostics + unified diff previews. |
| **MCP (`riffty mcp`)** | `riffty_review_changes` | Scoped git diff review (optional `Safe` auto-heal) | Gate every AI edit (`unstaged`, `staged`, or `branch_diff`). |
| **Terminal CLI** | `riffty check --fix <path>` | Writes `Safe` fixes to disk | Apply deterministic fixes transparently in the terminal. |
| **Terminal CLI** | `riffty verify ...` | Executes `--repro-cmd` | Prove a bug fix (`FAIL -> fix -> PASS`) behind the host shell permission prompt. |
| **Terminal CLI** | `riffty ab` / `riffty efficiency` | Runs benchmarks / analysis | Empirical `AB/BA` crossover & FinOps cost impact. |

---

## Standard 4-Step Workflow on a Target Repo

### 1. Diagnose First (Read-Only)
Before editing any code, inspect analyzer readiness and get a deterministic diagnostic baseline:
- Via MCP: call `riffty_doctor` and `riffty_check` (read-only dry-run).
- Via CLI:
  ```bash
  riffty doctor
  riffty check --fix --dry-run --summary .
  ```
- If working on a Java repo that needs Tier 2 semantic analysis and it is not installed yet, suggest `riffty runtime install java-tier2`.

### 2. Deterministic Fixes Before Generative Edits
Never manually rewrite code that `riffty` can fix deterministically:
```bash
riffty check --require-tier2 --fix <path>
# or without requiring Tier 2:
riffty check --fix <path>
```
`riffty` is **fail-closed**: it only applies byte-offset edits when semantic safety is proven, and leaves ambiguous cases as `ManualOnly`.

### 3. Fix Remaining `ManualOnly` Issues & Gate Every Edit
1. Inspect the remaining `ManualOnly` diagnostics (or the user's target bug).
2. Implement the minimal fix.
3. Immediately call `riffty_review_changes` (e.g., `target: "unstaged"`) or run `riffty check <path>` to verify zero new regressions.
4. If the repository has a **recurring custom bug pattern**, author a small declarative Refaster YAML rule (`.yml`) and run `riffty check --rules <file.yml> --fix <path>` so `riffty` applies it consistently across the codebase.

### 4. Prove the Fix & Protect CI
- For a reproducible bug, run the 5-gate Anti-Potemkin verifier:
  ```bash
  riffty verify --repo . --target <file> --symbol <symbol> --rule-id <rule-id> --repro-cmd "<failing repro>" --restore --format json
  ```
- Run the repository's own test suite to confirm end-to-end correctness.
- For legacy repositories with pre-existing violations, offer to freeze the baseline so CI only blocks new regressions:
  ```bash
  riffty check --update-baseline --baseline .riffty-baseline.json .
  ```

---

## Generating New Refaster YAML Rules

When a bug pattern repeats across a repository (or when the user asks you to turn a bug fix into a reusable rule), author a declarative **Refaster YAML** rule instead of editing every call site by hand.

### 1. Rule Schema & Applicability Policy
```yaml
rules:
  - id: <LANG>-REF-<SLUG>          # Unique stable ID (e.g., PY-REF-WARN-LEVEL, JSTS-REF-NAN, JAVA-REF-LOCALE)
    name: <kebab-case-name>        # Human-readable rule name
    language: python               # python | jsts | java | rust
    severity: error                # error | warning | info
    applicability: safe            # safe | unsafe | manual_only
    message: "<concise explanation of why the pattern is buggy and how to fix it>"
    pattern: "<AST pattern using $METAVARS>"
    replace: "<replacement template using the same $METAVARS>"
    # Optional — Multi-Span Class Recipes: coordinated non-overlapping edits in the same class/file
    companion_edits:
      - pattern: "<field declaration / constructor / sibling call pattern (supports $METAVARS)>"
        replace: "<coordinated replacement template>"
```

- **Multi-Span Class Recipes (`companion_edits`):** Whenever a deterministic fix requires coordinated edits across multiple locations inside the same class/file (e.g. changing a field type + constructor initialization + call sites, or refactoring a buffer field together with `decode()`/`flush()`), declare `companion_edits` instead of downgrading to `ManualOnly`. Companion edits share captured metavariables with the primary match and are applied atomically in the same `Fix` (and verified by `riffty rules test` including 2nd-pass idempotency).
- **Fail-closed applicability:** Use `safe` **only** when the rewrite is provably behavior-preserving in all contexts. If edge cases or type ambiguity exist, use `unsafe` or `manual_only` (omit `replace` for `manual_only` detection-only rules).

### 2. Mandatory Rule Validation Loop
Never hand an untested rule to the user. Always run:
1. **Validate syntax, duplicates, and conflicts:**
   ```bash
   riffty rules validate <rule_file.yml>
   ```
2. **Dry-run on the target repository (0 files modified):**
   ```bash
   riffty check --rules <rule_file.yml> --fix --dry-run --summary <path>
   ```
   Inspect the unified diffs to confirm zero false positives.
3. **Prove the rule fixes a real bug (`FAIL -> fix -> PASS`):**
   ```bash
   riffty verify --repo <path> --target <file> --symbol <symbol> \
     --rule-id <RULE_ID> --repro-cmd "<failing repro>" --restore --format json
   ```
4. **Persist or propose:**
   - For the current repo: add `rules = "<rule_file.yml>"` to `riffty.toml` so `riffty check` and `riffty mcp` load it automatically.
   - For reusable ecosystem rules: suggest opening a PR to `riffty-sh/riffty-assets` with the YAML rule and reproduction test.

