# C++ Language Support — Progress & Verification Log

Branch: `feat/lang-cpp`
Worktree: `/Users/jonatassouza/bin/dev/riffty-sh/.worktrees/lang-cpp`
License Policy: 3-Tier Fail-Closed (MIT / Apache-2.0 / Apache-2.0 WITH LLVM-exception / BSD-2 / BSD-3 / ISC ONLY; zero GPL/LGPL/AGPL/MPL/SSAL).

---

## CPP-M1: Tier 1 Syntactic Engine (`riffty_adapter_cpp_fast`) — COMPLETE

- **Commit:** `f6b12a7`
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

---

## CPP-M2: Refaster YAML, Architecture Edges, `verify` Runtime & Anti-Potemkin Benchmark — COMPLETE

- **Core Changes:**
  - Added `evaluate_cpp_refaster_rules`, `CppRefasterAnalyzer`, `cpp_rules_from_file`, `cpp_rules_from_str`, and `cpp_rules_from_query` in `riffty_adapter_refaster`, wired into `CppFastAnalyzer`, `riffty_cli`, and `riffty_mcp`.
  - Implemented `extract_cpp_edges` (`#include <...>` and `#include "..."` with comment skipping) in `crates/riffty_pipeline/src/architecture.rs` and added `enforces_cpp_include_forbid_rules`.
  - Implemented `detect_cpp_runtime` (`CMakeLists.txt` with `CMAKE_CXX_STANDARD`/`cxx_std_XX` parsing, `compile_commands.json`, `meson.build`, `Makefile`) in `crates/riffty_verify/src/runtime.rs` and added C++ extensions to `crates/riffty_verify/src/reachability.rs`.
  - Created external ecosystem pack `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/rules/ecosystems/cpp_security_core.yml` (`CPP-ECO-001`, `CPP-ECO-002`).
  - Created 4-step Anti-Potemkin benchmark `/Users/jonatassouza/bin/dev/riffty-sh/riffty-assets/benchmarks/cpp/case-01-tier1-security/`.
- **Test Results:**
  - `cargo test -p riffty_adapter_cpp_fast`: **16 passed, 0 failed** (0.00s)
  - `cargo test -p riffty_adapter_refaster`: **24 passed, 0 failed** (0.59s)
  - `cargo test -p riffty_pipeline`: **12 passed, 0 failed**
  - `cargo test -p riffty_verify`: **pass** (including `detects_cpp_cmake_and_compile_commands_runtimes`)
  - `riffty rules test cpp_security_core.yml`: **PASS (2 rules checked, 6 inline test cases, 0 failures)**
  - 4-step Anti-Potemkin benchmark (`case-01-tier1-security/run.sh`): **FAIL -> `riffty check --fix` (2 fixes in 26ms) -> 0 diagnostics (7ms) -> `clang++ -std=c++20` PASS**
  - `sealdag check crates/adapters/riffty_adapter_cpp_fast/src/lib.rs --format json`: **0 diagnostics** (26ms)
- **Latency:** Tier 1 CLI `riffty check --fix` (built-in + Refaster YAML): **26ms**; clean re-check: **7ms**.
