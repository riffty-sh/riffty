# C++ Language Support — Progress & Verification Log

Branch: `feat/lang-cpp`
Worktree: `/Users/jonatassouza/bin/dev/riffty-sh/.worktrees/lang-cpp`
License Policy: 3-Tier Fail-Closed (MIT / Apache-2.0 / Apache-2.0 WITH LLVM-exception / BSD-2 / BSD-3 / ISC ONLY; zero GPL/LGPL/AGPL/MPL/SSAL).

---

## CPP-M1: Tier 1 Syntactic Engine (`riffty_adapter_cpp_fast`) — COMPLETE

- **Core Changes:**
  - Enabled `"tree-sitter-cpp"` (`tree-sitter-cpp v0.23.4`, MIT) in `ast-grep-language` workspace dependency (`Cargo.toml`).
  - Added `Language::Cpp` (`.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx`, serde rename `"cpp"`, aliases `"cxx"`, `"cc"`, `"c++"`) to `crates/riffty_core/src/lib.rs`.
  - Added `AstGrepCppAdapter` (with function-body contextual fallback for fragments) to `crates/adapters/riffty_adapter_ast_grep/src/lib.rs`.
  - Added C++ lexical stripping (`//`, `/* ... */`, `"..."`, `'...'`, and C++11 raw string literals `R"delim(...)delim"` with `u8`/`u`/`U`/`L` prefixes) in `crates/adapters/riffty_adapter_refaster/src/lexical.rs`, scaffolding & matcher dispatch in `rule_store.rs`, and `#include <...>` rename-import handling in `lib.rs`.
  - Implemented `crates/adapters/riffty_adapter_cpp_fast` with 12 deterministic built-in rules (`CPP-001`..`CPP-012`), `CPP-006` `Applicability::Safe` autofix (`EVP_md5()`/`EVP_sha1()` -> `EVP_sha256()`), `// riffty:ignore` / `// sealdag:ignore` suppression, and `third_party/`/`vendor/`/`build/`/`.pb.cc` skipping.
  - Wired `CppFastAnalyzer` and `cpp_fast_rule_catalog()` into `apps/riffty_cli` (`check`, `explain`, `doctor`, `rules new --lang cpp`, `all_extensions`) and `apps/riffty_mcp`.
- **Test Results:**
  - `cargo test -p riffty_adapter_cpp_fast`: **15 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_core`: **17 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_pipeline`: **11 passed, 0 failed** (0.00s)
  - `cargo check --workspace`: **0 errors, 0 warnings**
  - `sealdag check crates/adapters/riffty_adapter_cpp_fast/src/lib.rs --format json`: **0 diagnostics** (22ms)
- **Latency:** Tier 1 single-file C++ analysis < 1ms in-process (verified `< 50ms` in `analyzer_port_is_deterministic_and_under_50ms`).
- **License Audit (CPP-M1):**
  - `tree-sitter-cpp v0.23.4` — MIT (PASS)
  - `ast-grep-core` / `ast-grep-language` — MIT (PASS)
- **Friction Notes:**
  - `tree-sitter-cpp` parses `reinterpret_cast<T>(x)` as a `call_expression` with a `template_function` callee rather than a `cast_expression`; handling `template_function` directly made `CPP-008` exact without regex fallbacks.
