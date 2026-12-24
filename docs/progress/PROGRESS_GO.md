# Go Language Support — Progress & Verification Log

Branch: `feat/lang-go`
Worktree: `/Users/jonatassouza/bin/dev/riffty-sh/.worktrees/lang-go`
License Policy: 3-Tier Fail-Closed (MIT / Apache-2.0 / BSD-2 / BSD-3 / ISC ONLY; zero GPL/LGPL/AGPL/MPL/SSAL).

---

## GO-M1: Tier 1 Syntactic Engine (`riffty_adapter_go_fast`) — COMPLETE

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
- **Latency:** Tier 1 single-file Go analysis < 1ms in-process (all 16 unit tests completed in <10ms total).
- **License Audit:** `tree-sitter-go v0.25.0` (MIT). Zero GPL/LGPL/AGPL dependencies.
- **Commit:** pending commit
- **Notes / Friction:**
  - `Fix` struct in `riffty_core` uses `required_imports` (not `imports`), and `AnalyzePassRequest` requires `allow_unsafe` and `pass_index`. Resolved cleanly on first compile pass.

---

## GO-M2: Refaster YAML, Architecture Edges, `verify` Runtime & Anti-Potemkin Benchmark — PENDING

---

## GO-M3: Tier 2 Semantic Sidecar (`plugins/riffty-go-runner` + `riffty_adapter_go_semantic`) — PENDING
