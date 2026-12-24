# Go Language Support — Progress & Verification Log

Branch: `feat/lang-go`
Worktree: `/Users/jonatassouza/bin/dev/riffty-sh/.worktrees/lang-go`
License Policy: 3-Tier Fail-Closed (MIT / Apache-2.0 / BSD-2 / BSD-3 / ISC ONLY; zero GPL/LGPL/AGPL/MPL/SSAL).

---

## GO-M1: Tier 1 Syntactic Engine (`riffty_adapter_go_fast`) — COMPLETE

- **Commit:** `b6cade4`
- **Core Changes:**
  - Enabled `"tree-sitter-go"` (MIT) in `ast-grep-language` workspace dependency (`Cargo.toml`).
  - Added `Language::Go` (`.go`) to `riffty_core`, `AstGrepGoAdapter` to `riffty_adapter_ast_grep`, and Go lexical/scaffold/import arms to `riffty_adapter_refaster`.
  - Implemented `crates/adapters/riffty_adapter_go_fast` with 12 deterministic built-in rules (`GO-001`..`GO-012`), `GO-001` `Applicability::Safe` autofix, `// riffty:ignore` suppression, and `_test.go`/`vendor/`/`testdata/`/`.pb.go` skipping.
  - Wired `GoFastAnalyzer` and `go_fast_rule_catalog()` into `riffty_cli` (`check`, `explain`, `rules new --lang go`) and `riffty_mcp`.
- **Test Results:**
  - `cargo test -p riffty_adapter_go_fast`: **16 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_core`: **17 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_pipeline`: **9 passed, 0 failed** (0.00s)
  - `sealdag check crates/adapters/riffty_adapter_go_fast/src/lib.rs --format json`: **0 diagnostics** (80ms)
- **Latency:** Tier 1 single-file Go analysis < 1ms in-process.

---

## GO-M2: Refaster YAML, Architecture Edges, `verify` Runtime & Anti-Potemkin Benchmark — COMPLETE

- **Commit:** `4009416`
- **Core Changes:**
  - Added `evaluate_go_refaster_rules`, `GoRefasterAnalyzer`, `go_rules_from_file`, `go_rules_from_str`, and `go_rules_from_query` in `riffty_adapter_refaster`; wired `evaluate_go_refaster_rules` into `GoFastAnalyzer`, `riffty_cli`, and `riffty_mcp`.
  - Enhanced `AstGrepGoAdapter` with `pre_process_pattern` + contextual wrapping (`keyed_element` and `func _() { ... }` statement/expression contexts) because `tree-sitter-go` requires top-level declarations at root.
  - Added `"go"` to `all_extensions` in `apps/riffty_cli/src/main.rs` so `riffty check` discovers `.go` files end-to-end.
  - Implemented `extract_go_edges` (single, aliased, and grouped `import ( ... )` blocks) in `crates/riffty_pipeline/src/architecture.rs`.
  - Implemented `detect_go_runtime` (`go.work` and `go.mod` version + toolchain parsing) in `crates/riffty_verify/src/runtime.rs`.
  - Created external ecosystem pack `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/rules/ecosystems/go_security_core.yml` (`GO-ECO-001`, `GO-ECO-002`) and 4-step Anti-Potemkin benchmark `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/benchmarks/go/case-01-tier1-security/`.
- **Test Results:**
  - `cargo test -p riffty_adapter_go_fast`: **17 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_adapter_refaster`: **23 passed, 0 failed** (0.43s)
  - `cargo test -p riffty_pipeline`: **10 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_verify`: **pass** (including `detects_go_mod_and_go_work_runtimes`)
  - `riffty rules test go_security_core.yml`: **PASS (2 rules checked, 6 inline test cases, 0 failures)**
  - 4-step Anti-Potemkin benchmark (`case-01-tier1-security/run.sh`): **FAIL -> `riffty check --fix` (2 fixes in 17ms) -> PASS (`go test -v ./...` green, 0 diagnostics in 12ms)**
  - `sealdag check crates/adapters/riffty_adapter_go_fast/src/lib.rs --format json`: **0 diagnostics** (58ms)
- **Latency:** Tier 1 CLI `riffty check --fix` on 2 Go files (built-in + Refaster YAML): **17ms** (dry-run: **12ms**).

---

## GO-M3: Tier 2 Semantic Sidecar (`plugins/riffty-go-runner` + `riffty_adapter_go_semantic`) — COMPLETE

- **Core Changes:**
  - Created Go 1.24 module `plugins/riffty-go-runner` using **100% Go stdlib** (`go/parser`, `go/types`, `go/ast`, `go/importer`, `go/token`, `go/constant`, `encoding/json`) with zero third-party dependencies.
  - Implemented 3 type-checked semantic rules:
    - `GO-SEM-001`: `crypto/tls.Config` `InsecureSkipVerify: true` (direct literal with Safe autofix + indirect bool variable/const assignment proven via `go/types`).
    - `GO-SEM-002`: Unchecked `error` return value on expression-statement calls proven via `types.Universe.Lookup("error")`.
    - `GO-SEM-003`: Unclosed `*net/http.Response.Body` or `io.Closer` (`Close() error` method set) in function scope.
  - Created Rust crate `crates/adapters/riffty_adapter_go_semantic` implementing `LanguageAnalyzerPort` with SHA-256 binary verification (`sha2`), fail-closed SHA-256 mismatch fallback, graceful Tier 1 degradation (`AnalysisProvenance.degraded_reason`), and `GO-001`/`GO-SEM-001` span deduplication.
  - Wired `go_tier2_rule_catalog()` into `riffty explain` and `GoSemanticAnalyzer` auto-discovery (`RIFFTY_GO_RUNNER_BIN` / sibling exe) into `riffty_cli`.
- **Test Results:**
  - `plugins/riffty-go-runner` (`go test -v ./...`): **3 passed, 0 failed**
  - `cargo test -p riffty_adapter_go_semantic`: **4 passed, 0 failed** (0.65s, including live compiled binary + SHA-256 integration test, missing-binary Tier 1 fallback, and SHA-256 mismatch fail-closed fallback)
  - `cargo test -p riffty_adapter_go_fast`: **17 passed, 0 failed** (0.00s)
  - `cargo check -p riffty_cli`: **0 errors, 0 warnings**
  - `sealdag check crates/adapters/riffty_adapter_go_semantic/src/lib.rs --format json`: **0 diagnostics** (14ms)
- **Latency Summary:**
  - **Tier 1 (in-process `tree-sitter-go`):** < 1ms per file; 12ms–17ms end-to-end CLI (`riffty check --fix` on 2 files + Refaster YAML).
  - **Tier 2 (`riffty-go-runner` `go/types` sidecar):** 261ms inside `go/types` (stdlib `crypto/tls` + `net/http` + `os` type-checking); 579ms cold end-to-end including SHA-256 verification and subprocess spawn.

---

## 3-Tier Fail-Closed License Audit

| Component | Dependency | License | Status |
| :--- | :--- | :--- | :--- |
| `riffty_adapter_go_fast` | `tree-sitter-go v0.25.0` | MIT | PASS |
| `riffty_adapter_go_fast` | `ast-grep-core` / `ast-grep-language` | MIT | PASS |
| `riffty_adapter_go_semantic` | `sha2`, `serde`, `serde_json` | MIT / Apache-2.0 | PASS |
| `plugins/riffty-go-runner` | Go 1.24 stdlib ONLY (`go.mod` has 0 external deps) | BSD-3-Clause | PASS |
| Prohibited tools | `golangci-lint` (GPL-3.0), any GPL/LGPL/AGPL/MPL/SSAL | BANNED | NOT USED |

---

## Lessons Learned & Friction Notes

1. **`tree-sitter-go` contextual patterns:** Bare expressions (`ioutil.ReadAll($R)`) and struct field elements (`MinVersion: tls.VersionTLS10`) are invalid at `source_file` root in `tree-sitter-go`. Preprocessing with `ast_grep_core::Language::pre_process_pattern` and wrapping into `Pattern::contextual` (unwrapping `statement_list`) made Go Refaster YAML rules work seamlessly.
2. **CLI extension discovery:** `apps/riffty_cli/src/main.rs` maintained a hardcoded `all_extensions` vector (`["py", "java", "rs"]`); adding `"go"` was caught immediately by the 4-step Anti-Potemkin benchmark.
3. **Zero-dep Go Tier 2 sidecar:** Implementing `plugins/riffty-go-runner` purely on Go stdlib (`go/parser`, `go/types`, `go/importer`, `go/constant`) keeps the binary self-contained (6.5MB), strictly BSD-3, and avoids any external dependency or license risk.
