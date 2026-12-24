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
