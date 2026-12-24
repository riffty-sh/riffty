# Specification: Deterministic Zig and C++ Language Support (Tier 1 & Tier 2)

## 1. Objective
Extend the `riffty` / `sealdag` deterministic analysis engine to support **Zig** (`.zig`, `.zon`) and **C++** (`.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx`) across both `AnalysisTier::Tier1Syntactic` (in-process Rust/Tree-sitter + Refaster YAML) and `AnalysisTier::Tier2Semantic` (compiler-verified sidecars using 100% permissive licenses).

## 2. Requirements (`REQ-xxx`)

### License & Determinism Invariants
- **REQ-PLT-001:** All runtime dependencies for Zig and C++ adapters MUST strictly comply with the 3-Tier Fail-Closed License Policy (`MIT`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2/3`, `ISC`); copyleft and source-available tools (`cppcheck` GPL-3.0, `flawfinder` GPL-2.0, `gcc` GPL-3.0) MUST NEVER be embedded or linked.
- **REQ-PLT-002:** All Tier 1 and Tier 2 diagnostics and autofix patches MUST be 100% deterministic across repeated runs on identical source inputs.
- **REQ-PLT-003:** When Tier 2 runtime or compiler toolchain (`zig` / `clang++` / `clangd`) is unavailable, analysis MUST degrade gracefully to Tier 1 with explicit `AnalysisProvenance.degraded_reason` and `remediation_hint`.

### Zig Support (`feat/lang-zig`)
- **REQ-ZIG-001:** The engine MUST recognize `Language::Zig` (`.zig`, `.zon`) in `riffty_core`, `riffty_pipeline`, and `riffty_cli`, powered by `tree-sitter-zig` (MIT) in `riffty_adapter_zig_fast` with at least 12 built-in security, reliability, and performance rules (`ZIG-001`..`ZIG-012`) including at least one `Applicability::Safe` autofix, executing in under 50 ms on unit fixtures.
- **REQ-ZIG-002:** The engine MUST evaluate Refaster YAML rules targeting `language: zig`, extract Zig `@import(...)` architecture edges in `riffty_pipeline`, detect `build.zig`/`build.zig.zon` runtimes in `riffty_verify`, and pass a 4-step Anti-Potemkin benchmark in `riffty-assets/benchmarks/zig/case-01-tier1-security/`.
- **REQ-ZIG-003:** The Zig Tier 2 semantic sidecar (`plugins/riffty-zig-runner` + `riffty_adapter_zig_semantic`) MUST use the permissive `zig` toolchain (`zig ast-check` / Zig stdlib AST & semantic compiler diagnostics, MIT) with SHA-256 verification and fail-closed fallback to Tier 1, emitting structured type/compile-verified diagnostics (`ZIG-SEM-001`..`ZIG-SEM-003`).

### C++ Support (`feat/lang-cpp`)
- **REQ-CPP-001:** The engine MUST recognize `Language::Cpp` (`.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh`, `.hxx`) in `riffty_core`, `riffty_pipeline`, and `riffty_cli`, powered by `tree-sitter-cpp` (MIT) in `riffty_adapter_cpp_fast` with at least 12 built-in security, reliability, and performance rules (`CPP-001`..`CPP-012`) including at least one `Applicability::Safe` autofix, executing in under 50 ms on unit fixtures.
- **REQ-CPP-002:** The engine MUST evaluate Refaster YAML rules targeting `language: cpp`, extract C++ `#include` architecture edges in `riffty_pipeline`, detect `CMakeLists.txt`/`compile_commands.json`/`meson.build`/`Makefile` runtimes in `riffty_verify`, and pass a 4-step Anti-Potemkin benchmark in `riffty-assets/benchmarks/cpp/case-01-tier1-security/`.
- **REQ-CPP-003:** The C++ Tier 2 semantic sidecar (`plugins/riffty-cpp-runner` + `riffty_adapter_cpp_semantic`) MUST use LLVM/Clang (`clang++ -fsyntax-only` / `libclang` AST/type diagnostics, Apache-2.0 WITH LLVM-exception — zero GPL) with SHA-256 verification and fail-closed fallback to Tier 1, emitting structured type/compiler-verified semantic diagnostics (`CPP-SEM-001`..`CPP-SEM-003`).

### Mirroring & Governance
- **REQ-MIR-001:** After Zig and C++ integration passes workspace tests and L1/L2 reviews, changes MUST mirror cleanly to `sealdag-sh/sealdag` via `rebrand_to_sealdag.py --apply --verify` with zero legacy brand residue and passing `cargo test`, followed by a deep process validation and Lessons Learned report in `riffty-assets/reports/`.
