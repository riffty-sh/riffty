# Zig Language Support — Progress & Verification Log

Branch: `feat/lang-zig`
Worktree: `/Users/jonatassouza/bin/dev/riffty-sh/.worktrees/lang-zig`
License Policy: 3-Tier Fail-Closed (`MIT` / `Apache-2.0` / `BSD-2/3` / `ISC` ONLY; zero GPL/LGPL/AGPL/MPL/SSAL).

---

## ZIG-M1: Tier 1 Syntactic Engine (`riffty_adapter_zig_fast`) — COMPLETE

- **Commit:** `bea1435`
- **Core Changes:**
  - Enabled `"tree-sitter-zig"` (`v1.1.2`, MIT) in `ast-grep-language` workspace dependency (`Cargo.toml`).
  - Added `Language::Zig` (`.zig`, `.zon`, serde rename `"zig"`) to `riffty_core`.
  - Added `AstGrepZigAdapter` (with contextual function-body expression/statement wrapping) to `riffty_adapter_ast_grep`.
  - Added Zig lexical stripping (`//` comments, `"..."` strings, `'...'` char literals, and `\\...` multiline strings), `rules new --lang zig` scaffolding, matcher dispatch, and `@import` rename arms to `riffty_adapter_refaster`.
  - Implemented `crates/adapters/riffty_adapter_zig_fast` with 12 deterministic built-in rules (`ZIG-001`..`ZIG-012`), `Applicability::Safe` autofixes for `ZIG-001` (`@setRuntimeSafety(false)` -> `true`) and `ZIG-005` (`std.crypto.hash.Md5`/`Sha1` -> `std.crypto.hash.sha2.Sha256`), `// riffty:ignore` suppression, and `test "..."` / `*_test.zig` skipping.
  - Wired `ZigFastAnalyzer` and `zig_fast_rule_catalog()` into `apps/riffty_cli` (`check`, `explain`, `doctor`, `rules new --lang zig`, `all_extensions` including `"zig"`, `"zon"`) and `apps/riffty_mcp`.
- **Test Results:**
  - `cargo test -p riffty_adapter_zig_fast`: **15 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_core`: **17 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_pipeline`: **11 passed, 0 failed** (0.00s)
  - `cargo check --workspace`: **0 errors, 0 warnings**
  - `sealdag check crates/adapters/riffty_adapter_zig_fast/src/lib.rs --format json`: **0 diagnostics** (19ms)
- **Latency:** Tier 1 single-file Zig analysis < 1ms in-process (all 15 unit tests finished in 0.00s).
- **License Audit (M1):**
  - `tree-sitter-zig v1.1.2` — **MIT** (PASS)
  - `ast-grep-core` / `ast-grep-language` — **MIT** (PASS)
- **Friction Notes:**
  1. In `tree-sitter-zig v1.1.2`, keywords `unreachable` and `undefined` appear as unnamed leaf nodes rather than named expression nodes; checking child tokens directly (excluding comments and `;`) resolved `ZIG-002`, `ZIG-004`, and `ZIG-010` cleanly.
  2. Verified Zig 0.17.1 stdlib exports (`std.crypto.hash.sha2.Sha256` rather than `std.crypto.hash.Sha256`) so `ZIG-005` Safe autofix emits valid compiling Zig code.

---

## ZIG-M2: Refaster YAML, Architecture Edges, `verify` Runtime & Anti-Potemkin Benchmark — COMPLETE

- **Commit:** `acad208`
- **Core Changes:**
  - Added `evaluate_zig_refaster_rules`, `ZigRefasterAnalyzer`, `zig_rules_from_file`, `zig_rules_from_str`, and `zig_rules_from_query` in `riffty_adapter_refaster`; wired into `ZigFastAnalyzer`, `riffty_cli`, and `riffty_mcp`.
  - Implemented `extract_zig_edges` (`@import("...")`) in `crates/riffty_pipeline/src/architecture.rs` with unit test `enforces_zig_import_forbid_rules`.
  - Implemented `detect_zig_runtime` (`build.zig.zon` `.minimum_zig_version` + `build.zig`) in `crates/riffty_verify/src/runtime.rs` and added `"zig"` to `crates/riffty_verify/src/reachability.rs`.
  - Created external ecosystem pack `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/rules/ecosystems/zig_security_core.yml` (`ZIG-ECO-001` AES-128-GCM -> AES-256-GCM, `ZIG-ECO-002` ChaCha8Poly1305 -> ChaCha20Poly1305).
  - Created 4-step Anti-Potemkin benchmark `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/benchmarks/zig/case-01-tier1-security/` (`baseline/`, `run.sh`, `README.md`) verified with real `zig 0.17.1` (`zig test`).
- **Test Results:**
  - `cargo test -p riffty_adapter_zig_fast`: **16 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_adapter_refaster`: **24 passed, 0 failed** (0.43s)
  - `cargo test -p riffty_pipeline`: **12 passed, 0 failed** (0.01s)
  - `cargo test -p riffty_verify`: **8 passed, 0 failed** (0.34s)
  - `riffty rules test zig_security_core.yml`: **PASS (2 rules checked, 6 inline test cases, 0 failures)**
  - 4-step Anti-Potemkin benchmark (`case-01-tier1-security/run.sh`): **FAIL (`zig test` 1/3 passed, 2 failed) -> `riffty check --fix` (3 fixes in 30ms) -> PASS (`zig test` All 3 tests passed, 0 diagnostics in 10ms)**
  - `sealdag check crates/adapters/riffty_adapter_zig_fast/src/lib.rs --format json`: **0 diagnostics** (20ms)
- **Latency:** Tier 1 CLI `riffty check --fix` on 2 Zig files (built-in + Refaster YAML): **30ms** (clean check: **10ms**).

---

## ZIG-M3: Tier 2 Semantic Sidecar (`plugins/riffty-zig-runner` + `riffty_adapter_zig_semantic`) — COMPLETE

- **Core Changes:**
  - Built `plugins/riffty-zig-runner` (1.3MB ReleaseSafe native binary) using **100% Zig 0.17.1 stdlib** (`std.zig.Ast`, `std.zig.AstGen`, `std.zig.Zir`, `std.json`, `std.Io`) with zero third-party dependencies.
  - Supports `--self-test` (`{"status":"ok","zig_version":"0.17.1","engine":"std.zig.Ast+AstGen"}`) and JSON stdin/stdout analysis mode.
  - Implemented 3 compiler-verified semantic rules:
    - `ZIG-SEM-001`: Direct & indirect (`const safety = false; @setRuntimeSafety(safety)`) runtime safety disabling (Safe autofix on direct form) + import-resolved weak crypto (`std.crypto.hash.Md5`/`Sha1`).
    - `ZIG-SEM-002`: Real Zig compiler syntax (`std.zig.Ast.parse`) and ZIR semantic (`std.zig.AstGen.generate`) errors (e.g., unused locals/captures, undeclared identifiers, invalid builtins) with exact compiler byte spans.
    - `ZIG-SEM-003`: Allocator leak detection (`alloc`/`dupe`/`create`/`allocSentinel`) without matching `defer`/`errdefer` `free`/`destroy` or ownership `return` in function scope.
  - Created Rust crate `crates/adapters/riffty_adapter_zig_semantic` implementing `LanguageAnalyzerPort` with SHA-256 binary verification (`sha2`), fail-closed SHA-256 mismatch fallback to Tier 1, graceful Tier 1 degradation (`AnalysisProvenance.degraded_reason` + `remediation_hint`), and `ZIG-001`/`ZIG-005` <-> `ZIG-SEM-001` span deduplication.
  - Wired `zig_tier2_rule_catalog()` into `riffty explain` and `ZigSemanticAnalyzer` auto-discovery (`RIFFTY_ZIG_RUNNER_BIN` / sibling exe) into `apps/riffty_cli`.
- **Test Results:**
  - `zig test plugins/riffty-zig-runner/main.zig`: **3 passed, 0 failed**
  - `./target/riffty-zig-runner --self-test`: **PASS** (`{"status":"ok","zig_version":"0.17.1","engine":"std.zig.Ast+AstGen"}`)
  - `cargo test -p riffty_adapter_zig_semantic`: **4 passed, 0 failed** (0.03s, including live compiled binary + SHA-256 integration test, missing-binary Tier 1 fallback, and SHA-256 mismatch fail-closed fallback)
  - `cargo test -p riffty_adapter_zig_fast`: **16 passed, 0 failed** (0.00s)
  - `cargo check --workspace`: **0 errors, 0 warnings**
  - `sealdag check crates/adapters/riffty_adapter_zig_semantic/src/lib.rs --format json`: **0 diagnostics** (14ms)
- **Latency Summary:**
  - **Tier 1 (in-process `tree-sitter-zig`):** < 1ms per file; 10ms–30ms end-to-end CLI (`riffty check --fix` on 2 files + Refaster YAML).
  - **Tier 2 (`riffty-zig-runner` `std.zig.Ast+AstGen` sidecar):** 1ms inside `AstGen`; **15ms** cold end-to-end including SHA-256 verification and subprocess spawn.

---

## 3-Tier Fail-Closed License Audit

| Component | Dependency | License | Status |
| :--- | :--- | :--- | :--- |
| `riffty_adapter_zig_fast` | `tree-sitter-zig v1.1.2` | MIT | PASS |
| `riffty_adapter_zig_fast` | `ast-grep-core` / `ast-grep-language` | MIT | PASS |
| `riffty_adapter_zig_semantic` | `sha2`, `serde`, `serde_json` | MIT / Apache-2.0 | PASS |
| `plugins/riffty-zig-runner` | Zig 0.17.1 stdlib ONLY (`std.zig.Ast`, `std.zig.AstGen`, 0 external deps) | MIT | PASS |
| Prohibited tools | Any GPL / LGPL / AGPL / MPL / SSAL | BANNED | NOT USED |

---

## Lessons Learned & Friction Notes

1. **`tree-sitter-zig` unnamed keyword nodes:** `unreachable` and `undefined` are parsed as unnamed leaf tokens in `tree-sitter-zig v1.1.2`, so AST traversals for `ZIG-002`, `ZIG-004`, and `ZIG-010` must inspect child tokens directly (excluding comments/semicolons) rather than filtering strictly by `is_named()`.
2. **Zig 0.17.1 stdlib API verification:**
   - Cryptographic SHA-256 lives at `std.crypto.hash.sha2.Sha256` (not `std.crypto.hash.Sha256`); verifying against the installed stdlib ensured `ZIG-005` Safe autofixes compile cleanly under `zig test`.
   - Zig 0.17.1 uses `std.process.Init` (`init.arena`, `init.io`, `init.minimal.args`), `std.Io.File.stdin().reader(io, &buf)`, and `arena.allocSentinel(u8, len, 0)` (replacing legacy `dupeZ`).
3. **In-process Zig compiler frontend (`std.zig.AstGen`):** Embedding `std.zig.Ast.parse` + `std.zig.AstGen.generate` directly inside `riffty-zig-runner` yields a tiny 1.3MB MIT-only binary with **15ms** cold end-to-end Tier 2 latency and zero external dependencies.
