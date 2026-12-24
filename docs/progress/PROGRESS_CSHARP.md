# C# Language Support Progress (`feat/lang-csharp`)

## License Compliance Policy
- **3-Tier Fail-Closed License Policy**: Strictly permissive dependencies (`MIT`, `Apache-2.0`, `BSD-2/3`, `ISC`).
- `tree-sitter-c-sharp` (v0.23.5 via `ast-grep-language` feature): **MIT** — compliant.
- ZERO `GPL`, `LGPL`, `AGPL`, `MPL`, `SSAL` (`SecurityCodeScan`, `SonarAnalyzer.CSharp`) dependencies.

---

## CS-M1: Tier 1 Syntactic Engine (`riffty_adapter_csharp_fast`) — COMPLETED
- **Scope**:
  - Enabled `"tree-sitter-c-sharp"` feature on `ast-grep-language` in workspace `Cargo.toml`.
  - Added `Language::CSharp` (`.cs`, serde rename `"csharp"`, aliases `"cs"`, `"c_sharp"`) in `riffty_core`.
  - Added `AstGrepCSharpAdapter` in `riffty_adapter_ast_grep` and lexical/rule-store support for `Language::CSharp` in `riffty_adapter_refaster`.
  - Implemented `crates/adapters/riffty_adapter_csharp_fast` with 12 deterministic built-in rules (`CS-001`..`CS-012`), including `Safe` autofix for `CS-003` (`MD5.Create()`/`SHA1.Create()` -> `SHA256.Create()`), `// riffty:ignore` suppression, and `csharp_fast_rule_catalog()`.
  - Wired `CSharpFastAnalyzer` into `apps/riffty_cli` (`check`, `explain`, `doctor`, `rules new --lang csharp`) and `apps/riffty_mcp`.
- **Verification**:
  - `cargo test -p riffty_adapter_csharp_fast -p riffty_core -p riffty_pipeline`: **41/41 passed** (`riffty_adapter_csharp_fast`: 15/15 in 0.01s; `riffty_core`: 17/17; `riffty_pipeline`: 9/9).
  - `cargo check --workspace`: **PASS** (0 warnings, 0 errors).
  - `sealdag check crates/adapters/riffty_adapter_csharp_fast/src/lib.rs --format json`: **0 diagnostics** (19ms).
- **Latency**:
  - Tier 1 C# multi-rule pass: **~1ms/pass** (verified `< 50ms` across 10 deterministic iterations).
- **Lessons / Friction**:
  - For `CS-012` (`new Random()` in security context), walking ancestors needed to prioritize `method_declaration`/`field_declaration`/`property_declaration` over `local_declaration_statement` so `var rng = new Random();` inside `GenerateResetToken()` picks up the enclosing method name.
  - `Diagnostic` requires `rule_name` and `type_proof`, and `Edit` takes `{ range, replacement }` without `file_id`.
- **Commit**: `16ea277`

---

## CS-M2: Refaster YAML, Architecture Edges, `verify` Runtime & Anti-Potemkin Benchmark — COMPLETED
- **Scope**:
  - Added `evaluate_csharp_refaster_rules` and `CSharpRefasterAnalyzer` (`language: csharp`) in `riffty_adapter_refaster`, wired into `CSharpFastAnalyzer::analyze_pass`.
  - Added C# `using` / `namespace` edge extraction (`extract_csharp_edges`) in `crates/riffty_pipeline/src/architecture.rs` (handles `global using`, `using static`, alias `using A = B`, skips `using var` / `using (...)`).
  - Added `.NET` / C# runtime detection (`detect_dotnet_runtime` for `*.csproj`, `*.sln`, `global.json`, `Directory.Build.props`) in `crates/riffty_verify/src/runtime.rs` and added `"cs"` to `reachability.rs` + CLI `all_extensions`.
  - Created external ecosystem pack `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/rules/ecosystems/csharp_security_core.yml` and 4-step Anti-Potemkin benchmark `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/benchmarks/csharp/case-01-tier1-security/`.
- **Verification**:
  - `cargo test -p riffty_adapter_refaster -p riffty_adapter_csharp_fast -p riffty_pipeline -p riffty_verify`: **55/55 passed** (`riffty_adapter_csharp_fast`: 16/16; `riffty_adapter_refaster`: 23/23; `riffty_pipeline`: 10/10; `riffty_verify`: 6/6).
  - 4-step Anti-Potemkin benchmark (`case-01-tier1-security/run.sh` with `.NET 11.0.101`): **PASS** (`FAIL` on 16/20-byte MD5/SHA1 -> `riffty check --fix` auto-healed 2 fixes in 48ms -> `0 remaining diagnostics` in 6ms -> `PASS` with 32-byte SHA-256).
  - `riffty rules test csharp_security_core.yml`: **PASS** (2 rules, 6 inline test cases, 0 failures).
  - `sealdag check` on modified Rust files: **0 diagnostics** (29ms).
- **Lessons / Friction**:
  - The 4-step Anti-Potemkin benchmark immediately caught a real bug: `apps/riffty_cli/src/main.rs` had a hardcoded `all_extensions = vec!["py", "java", "rs"]` missing `"cs"`, causing `riffty check` to skip `.cs` files until `"cs"` was added.
  - `RuleEffect` enum does not have `crypto`; use `correctness` / `authz` / `compatibility` in Refaster YAML rules and scaffolding.
- **Commit**: `58b6a1a`

---

## CS-M3: Tier 2 Semantic Sidecar (`plugins/riffty-csharp-runner` / Roslyn + `riffty_adapter_csharp_semantic`) — COMPLETED
- **Scope**:
  - Created `.NET 11.0` console sidecar `plugins/riffty-csharp-runner/` powered by `Microsoft.CodeAnalysis.CSharp` `4.12.0` (MIT) using `CSharpCompilation` + `SemanticModel` over JSON stdin/stdout with UTF-16 -> UTF-8 byte-offset conversion.
  - Implemented 3 deterministic Roslyn semantic rules:
    - `CS-SEM-001`: Type-resolved weak cryptography (`System.Security.Cryptography.MD5` / `SHA1`, including type aliases like `using LegacyHash = System.Security.Cryptography.MD5;` and obsolete `*CryptoServiceProvider`/`*Managed` constructors) with `Safe` autofix.
    - `CS-SEM-002`: Type-resolved sync-over-async `.Result` / `.Wait()` on `Task`/`Task<T>`/`ValueTask`/`ValueTask<T>` inside `async` callables (zero false positives on non-Task `.Result` properties).
    - `CS-SEM-003`: Type-resolved `System.IDisposable` / `System.IAsyncDisposable` local object creation not wrapped in `using`, returned, or explicitly disposed.
  - Created Rust crate `crates/adapters/riffty_adapter_csharp_semantic` implementing `LanguageAnalyzerPort` with fail-closed SHA-256 verification (`verify_runner_sha256`), graceful fallback to Tier 1 `CSharpFastAnalyzer` (`AnalysisProvenance.degraded_reason`), and CLI `explain` + sidecar wiring.
- **Verification**:
  - `dotnet build -c Release` (`plugins/riffty-csharp-runner`): **0 warnings, 0 errors**.
  - `dotnet RifftyCSharpRunner.dll --self-test`: **4/4 passed** (including multi-byte UTF-8 emoji offset slicing).
  - `cargo test -p riffty_adapter_csharp_semantic -p riffty_adapter_csharp_fast`: **21/21 passed** (`riffty_adapter_csharp_semantic`: 5/5 including live Roslyn integration test; `riffty_adapter_csharp_fast`: 16/16).
  - `cargo check --workspace`: **PASS** (0 warnings, 0 errors).
  - `sealdag check crates/adapters/riffty_adapter_csharp_semantic/src/lib.rs --format json`: **0 diagnostics** (14ms).
- **Latency Metrics**:
  - Tier 1 (`tree-sitter-c-sharp` in-process): **~1ms/pass** (48ms CLI end-to-end with `--fix`, 6ms clean check).
  - Tier 2 (`Roslyn 4.12.0.0` sidecar cold-start): **489ms end-to-end** (452ms inside Roslyn sidecar).
- **Full License Audit (3-Tier Fail-Closed)**:
  - Rust crates: `tree-sitter-c-sharp v0.23.5` (**MIT**), workspace deps (**MIT / Apache-2.0**).
  - .NET NuGet transitive graph (`obj/project.assets.json` — 3 packages total):
    - `Microsoft.CodeAnalysis.CSharp` 4.12.0 (**MIT**)
    - `Microsoft.CodeAnalysis.Common` 4.12.0 (**MIT**)
    - `Microsoft.CodeAnalysis.Analyzers` 3.3.4 (**MIT**)
  - **ZERO** `GPL`, `LGPL`, `AGPL`, `MPL`, or `SSAL` (`SecurityCodeScan`, `SonarAnalyzer.CSharp`) dependencies.
- **Lessons / Friction**:
  - Roslyn `TextSpan` uses UTF-16 code units while Rust `TextRange` uses UTF-8 byte offsets; explicit `Utf16ToUtf8Offset` conversion is essential for multi-byte UTF-8 files (verified via emoji self-test).
  - Storing `CSharpFastAnalyzer` directly inside `CSharpSemanticAnalyzer` avoids needing `Clone` on `RefasterYamlRule`.


