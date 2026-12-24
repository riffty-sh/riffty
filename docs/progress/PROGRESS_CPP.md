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

- **Commit:** `84689a0`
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

---

## CPP-M3: Tier 2 Semantic Sidecar (`plugins/riffty-cpp-runner` + `riffty_adapter_cpp_semantic`) — COMPLETE

- **Core Changes:**
  - Built standalone C++20 sidecar `plugins/riffty-cpp-runner/main.cpp` compiled with Homebrew LLVM/Clang 23.1.7 (`/opt/homebrew/opt/llvm/bin/clang++ -std=c++20 -O2 -Wall -Wextra`, **0 warnings, 0 third-party dependencies, 0 GPL**).
  - Implemented JSON stdin/stdout protocol + `--self-test` backed by real Clang semantic diagnostics (`-fsyntax-only -Wall -Wextra -Wformat-security -Wuninitialized -Wreturn-stack-address -Wsizeof-pointer-memaccess`) and Clang JSON AST (`-Xclang -ast-dump=json`):
    - `CPP-SEM-001`: Clang semantic AST (`CallExpr` -> `DeclRefExpr`) resolved weak digest (`EVP_md5`/`EVP_sha1`, with `Applicability::Safe` autofix to `EVP_sha256()` on direct calls) or unsafe unbounded C API (`gets`/`strcpy`/`strcat`/`sprintf`/`vsprintf`), including through macros and type aliases.
    - `CPP-SEM-002`: Compiler-verified Clang semantic diagnostics (`-Wformat-security`, `-Wuninitialized`, `-Wreturn-stack-address`, `-Wsizeof-pointer-memaccess`, `-Wdangling`, `-Wuse-after-free`, `-Warray-bounds`).
    - `CPP-SEM-003`: Clang AST-verified raw `CXXNewExpr` allocation without a smart pointer wrapper (`unique_ptr`/`shared_ptr`) or `CXXDeleteExpr` in enclosing function scope.
  - Created Rust crate `crates/adapters/riffty_adapter_cpp_semantic` implementing `LanguageAnalyzerPort` with SHA-256 binary verification (`sha2`), fail-closed SHA-256 mismatch fallback to Tier 1, graceful Tier 1 degradation (`AnalysisProvenance.degraded_reason` + `remediation_hint`), and span deduplication against Tier 1 (`CPP-001`/`CPP-002`/`CPP-003`/`CPP-006`/`CPP-007`).
  - Wired `cpp_tier2_rule_catalog()` into `riffty explain` and `CppSemanticAnalyzer` auto-discovery (`RIFFTY_CPP_RUNNER_BIN` / sibling exe) into `apps/riffty_cli`.
- **Test Results:**
  - `target/riffty-cpp-runner --self-test`: **PASS** (`cpp_sem_001: true`, `cpp_sem_002: true`, `cpp_sem_003: true`, 78ms–158ms)
  - `cargo test -p riffty_adapter_cpp_semantic`: **4 passed, 0 failed** (0.11s, including live Clang binary + SHA-256 verification + macro-expanded `EVP_md5()` + Safe autofix + Tier 1 deduplication + missing-binary fallback + SHA-256 mismatch fail-closed fallback)
  - `cargo test -p riffty_adapter_cpp_fast`: **16 passed, 0 failed** (0.00s)
  - `cargo check --workspace`: **0 errors, 0 warnings**
  - `sealdag check crates/adapters/riffty_adapter_cpp_semantic/src/lib.rs --format json`: **0 diagnostics** (14ms)
- **Latency Summary (Tier 1 vs Tier 2):**
  - **Tier 1 (in-process `tree-sitter-cpp`):** < 1ms per file; 7ms–26ms end-to-end CLI (`riffty check --fix` on C++ file with 12 built-in rules + Refaster YAML).
  - **Tier 2 (`riffty-cpp-runner` LLVM/Clang 23.1.7 sidecar):** 78ms–158ms inside Clang (`-fsyntax-only` diagnostics + `-Xclang -ast-dump=json`); ~110ms end-to-end in Rust integration test including SHA-256 verification and subprocess spawn.

---

## 3-Tier Fail-Closed License Audit

| Component | Dependency | License | Status |
| :--- | :--- | :--- | :--- |
| `riffty_adapter_cpp_fast` | `tree-sitter-cpp v0.23.4` | MIT | PASS |
| `riffty_adapter_cpp_fast` | `ast-grep-core` / `ast-grep-language` | MIT | PASS |
| `riffty_adapter_cpp_semantic` | `sha2`, `serde`, `serde_json` | MIT / Apache-2.0 | PASS |
| `plugins/riffty-cpp-runner` | C++20 stdlib + POSIX ONLY (0 third-party deps) | Apache-2.0 | PASS |
| Tier 2 Compiler Frontend | LLVM / Clang 23.1.7 (`clang++`) | Apache-2.0 WITH LLVM-exception | PASS |
| Prohibited tools | `cppcheck` (GPL-3.0), `flawfinder` (GPL-2.0), `gcc` (GPL-3.0) | BANNED | NOT USED |

---

## Lessons Learned & Friction Notes

1. **`tree-sitter-cpp` `reinterpret_cast` AST shape:** `tree-sitter-cpp` represents `reinterpret_cast<T>(x)` as a `call_expression` whose `function` field is a `template_function` rather than a `cast_expression`. Matching `template_function` directly avoided false positives and kept `CPP-008` purely AST-driven.
2. **Clang JSON AST file tracking & macro spans:** Clang `-Xclang -ast-dump=json` omits repeated `"file"` keys on consecutive declarations in the same header and emits `expansionLoc` instead of direct `offset` on macro-expanded nodes. Tracking `current_file` during pre-order traversal of `TranslationUnitDecl` and falling back to `expansionLoc` cleanly skips system headers while resolving macro-wrapped `EVP_md5()` calls to exact user-source byte ranges.
3. **Zero-dependency C++20 sidecar:** Writing `plugins/riffty-cpp-runner` with a compact self-contained JSON parser and POSIX `fork`/`execvp`/`select` (no shell, no `system()`, no third-party JSON library) kept compilation warning-free under `-Wall -Wextra`, sub-160ms at runtime, and 100% compliant with the 3-Tier Fail-Closed License Policy.
