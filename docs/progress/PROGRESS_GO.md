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
- **License Audit:** `tree-sitter-go v0.25.0` (MIT). Zero GPL/LGPL/AGPL dependencies.

---

## GO-M2: Refaster YAML, Architecture Edges, `verify` Runtime & Anti-Potemkin Benchmark — COMPLETE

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
- **Latency:** Tier 1 CLI `riffty check --fix` on 2 Go files (built-in + Refaster YAML): **17ms** (dry-run check: **12ms**).
- **Lessons / Friction:**
  - `tree-sitter-go` rejects bare expressions/struct fields at root; wrapping via `ast_grep_core::Language::pre_process_pattern` + `Pattern::contextual` (unwrapping `statement_list`) resolved both expression and `keyed_element` Refaster patterns cleanly.
  - `apps/riffty_cli/src/main.rs` had a hardcoded `all_extensions` list (`["py", "java", "rs"]`) that would have skipped `.go` files; caught immediately by the 4-step Anti-Potemkin benchmark!

---

## GO-M3: Tier 2 Semantic Sidecar (`plugins/riffty-go-runner` + `riffty_adapter_go_semantic`) — PENDING
