# Specification: Deterministic Go and C# Language Support (Tier 1 & Tier 2)

## 1. Objective
Extend the `riffty` / `sealdag` deterministic analysis engine to support **Go** (`.go`) and **C#** (`.cs`) across both `AnalysisTier::Tier1Syntactic` (in-process Rust/Tree-sitter + Refaster YAML) and `AnalysisTier::Tier2Semantic` (compiler-verified sidecars using 100% permissive licenses).

## 2. Requirements (`REQ-xxx`)

### License & Determinism Invariants
- **REQ-PLT-001:** All runtime dependencies for Go and C# adapters MUST strictly comply with the 3-Tier Fail-Closed License Policy (`MIT`, `Apache-2.0`, `BSD-2/3`, `ISC`); copyleft and source-available tools (`golangci-lint` GPL-3.0, `SecurityCodeScan` LGPL-3.0, `SonarAnalyzer.CSharp` SSAL) MUST NEVER be embedded or linked.
- **REQ-PLT-002:** All Tier 1 and Tier 2 diagnostics and autofix patches MUST be 100% deterministic across repeated runs on identical source inputs.
- **REQ-PLT-003:** When Tier 2 runtime or project restore state is unavailable, analysis MUST degrade gracefully to Tier 1 with explicit `AnalysisProvenance.degraded_reason` and `remediation_hint`.

### Go Support (`feat/lang-go`)
- **REQ-GO-001:** The engine MUST recognize `Language::Go` (`.go`) in `riffty_core`, `riffty_pipeline`, and `riffty_cli`, powered by `tree-sitter-go` (MIT) in `riffty_adapter_go_fast` with at least 12 built-in security, reliability, and performance rules (`GO-001`..`GO-012`) executing in under 50 ms on unit fixtures.
- **REQ-GO-002:** The engine MUST evaluate Refaster YAML rules targeting `language: go`, extract Go package/import architecture edges in `riffty_pipeline`, and detect `go.mod`/`go.work` runtimes in `riffty_verify`.
- **REQ-GO-003:** The Go Tier 2 semantic sidecar (`plugins/riffty-go-runner`) MUST use `golang.org/x/tools/go/analysis` (BSD-3-Clause) and permissive analyzers to perform type-checked semantic analysis and emit structured diagnostics/fixes integrated via `riffty_adapter_go_semantic`.

### C# Support (`feat/lang-csharp`)
- **REQ-CS-001:** The engine MUST recognize `Language::CSharp` (`.cs`) in `riffty_core`, `riffty_pipeline`, and `riffty_cli`, powered by `tree-sitter-c-sharp` (MIT) in `riffty_adapter_csharp_fast` with at least 12 built-in security, reliability, and performance rules (`CS-001`..`CS-012`) executing in under 50 ms on unit fixtures.
- **REQ-CS-002:** The engine MUST evaluate Refaster YAML rules targeting `language: csharp`, extract C# `using`/`namespace` architecture edges in `riffty_pipeline`, and detect `*.csproj`/`*.sln`/`global.json` runtimes in `riffty_verify`.
- **REQ-CS-003:** The C# Tier 2 semantic sidecar (`plugins/riffty-csharp-runner`) MUST use Roslyn (`Microsoft.CodeAnalysis.CSharp`, MIT) and permissive analyzers to perform semantic compilation analysis and emit structured diagnostics/fixes integrated via `riffty_adapter_csharp_semantic`.

### Mirroring & Governance
- **REQ-MIR-001:** After Go and C# integration passes workspace tests and L1/L2 reviews, changes MUST mirror cleanly to `sealdag-sh/sealdag` via `rebrand_to_sealdag.py --apply --verify` with zero legacy brand residue and passing `cargo test`.
