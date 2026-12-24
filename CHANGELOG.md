# Changelog

All notable changes to `riffty` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.3](https://github.com/riffty-sh/riffty/compare/v0.4.2...v0.4.3) (2026-12-24)


### Added

* **ab:** complete Milestone 0 core manifest, git attestation, tamper guard & Zero-RCE boundary ([20b0781](https://github.com/riffty-sh/riffty/commit/20b07814baca85658416665b6773a1922ff20312))
* **ab:** complete Milestone 1 deterministic A/B execution, JUnit/TAP parsers, sandboxed runner & verdict comparator ([9676c75](https://github.com/riffty-sh/riffty/commit/9676c75e12db9b3d0c9cf3258f8b9768ff343409))
* **ab:** complete Milestone 2 interleaved A/B/A/B perf benchmarking, read-only scan & verify-report ([91f1826](https://github.com/riffty-sh/riffty/commit/91f1826ce30de7bc08040789207e8fe996a742e9))
* **adapters:** add ty semantic type adapter, ast-grep matcher, and refaster engine ([fdf800c](https://github.com/riffty-sh/riffty/commit/fdf800c0dd7a17a7011f6621149874d0fd0c5bb6))
* **adapters:** implement filesystem VFS, git diff, and ruff_ast syntax/import adapters ([7a68ab1](https://github.com/riffty-sh/riffty/commit/7a68ab148698323198508b818eef3932a22865cb))
* add Refaster pack sugar/extends/validation and cross-language architecture engine ([51aff77](https://github.com/riffty-sh/riffty/commit/51aff771b2e994215cb07d7b5d7e2b1bc1bf8724))
* **architecture:** add cross-language baseline freezing and full Java FQN guardrail coverage ([165077d](https://github.com/riffty-sh/riffty/commit/165077dee5743da73fdad3227234641fa370c7f1))
* **cli:** add nvidia/nemotron-3-ultra-550b-a55b:free to curated models catalog ([7bfbe28](https://github.com/riffty-sh/riffty/commit/7bfbe28859078b0f4df3c71d77815dbcb0a09fb5))
* **cli:** implement riffty CLI subcommands, config loader, and E2E tests ([253cbc0](https://github.com/riffty-sh/riffty/commit/253cbc02745404785782eba0cb580ad36a4497cb))
* **cli:** migrate config to cli.yml, add config set/show, wire defaults, and add riffty prove ([2ae4150](https://github.com/riffty-sh/riffty/commit/2ae41500d5d3db128f4950aabf952f368fb224bc))
* **cli:** P04 repeatable --rules dir loading, grouped check --help & explicit review/ab DX ([5f72d35](https://github.com/riffty-sh/riffty/commit/5f72d35ebbf72a264b7ece6a27d75c1b560d7e75))
* **cli:** promote riffty models and riffty config to top-level Rust CLI (0600 secrets + cli.json) ([a172ce4](https://github.com/riffty-sh/riffty/commit/a172ce4892afa5b21b8a051fabfa7cddba6c49a0))
* **contract,docs:** add typed LicenseDistribution enum, L1 check, and sync core docs ([0f73f33](https://github.com/riffty-sh/riffty/commit/0f73f33c3be5b8de56c916f548bceaab96ff28d8))
* **contract:** add deterministic riffty_contract v1 crate, 5-level riffty contract check CLI, and 17 positive/negative fixtures ([89e86dc](https://github.com/riffty-sh/riffty/commit/89e86dcb9e5dc1a657e5bde33f5c3c18ead6412c))
* **core:** add pure domain types, UTF-8 ByteOffset/TextRange, and port traits ([5210cf6](https://github.com/riffty-sh/riffty/commit/5210cf6302c0b10d7728c62034f362705a9db037))
* **diagnostics:** add official reference URLs across CLI, JSON, SARIF, and explain; bump v0.4.2 ([064867b](https://github.com/riffty-sh/riffty/commit/064867bfe3192006ecd2c3afdf433bf4e458d4ff))
* **dx:** emit actionable ManualOnly audit cards (manual_reason, checklist, reference_url) and fix JAVA-OBJMAP-001 ManualOnly message ([772721e](https://github.com/riffty-sh/riffty/commit/772721e0fbb11ad48f48ba573082e62da101a821))
* **finops,ab:** Q02 export CI95/p_value, --verified-only FinOps, and head-to-head shared-baseline comparison ([0b39204](https://github.com/riffty-sh/riffty/commit/0b3920436b4949ff4784afe6f502ced40d3f185f))
* **infra,ab:** surface OpenCost idle/shared costs, avg_over_time memory PromQL, and statistical notes ([f018374](https://github.com/riffty-sh/riffty/commit/f0183740fd858408d164ce3a2503e9fb3c08437c))
* **java,docs:** ship Java plugin Milestones 0-3 and add JS/TS plugin RFC ([33d261e](https://github.com/riffty-sh/riffty/commit/33d261e4a68c24e5a371971917977d2d399a0683))
* **jsts:** complete Milestone 0 core plumbing, WorkspaceResolver, ast-grep JS/TS & MCP gate ([a65f565](https://github.com/riffty-sh/riffty/commit/a65f565b2649b029aeb72958210162222eee4167))
* **jsts:** complete Milestone 1 pure-Rust oxc Tier 1 engine & 6 core rules ([f1ece1a](https://github.com/riffty-sh/riffty/commit/f1ece1afa0a4b22c3313582b3374b8282ec6b05e))
* **jsts:** complete Milestone 2 pure-Rust tsrs TS7 Tier 2 semantic analyzer ([b99464a](https://github.com/riffty-sh/riffty/commit/b99464a47839dca744e5e3b3e2bd044740d0f46c))
* **jsts:** complete Milestone 3 architecture guardrails, incremental cache & ecosystem packs ([0aa10d6](https://github.com/riffty-sh/riffty/commit/0aa10d67990e75b8a5dfd74652a5b79b2e76f3d2))
* **m06:** implement 9 Rust RSI fixes (P0-01/03/06/07, P1-04/06/07, P2-02/03) ([0d634a4](https://github.com/riffty-sh/riffty/commit/0d634a483efa6d8d63db0a94497604261ba44ec3))
* **m07:** implement 19 0-token AST/CFG bug-discovery rules (RSI-P0-02) ([60fb151](https://github.com/riffty-sh/riffty/commit/60fb151619bba80f56f11b86311498a3fb29ab88))
* **mcp:** implement rmcp server with stdio transport and diff review tools ([f5711ca](https://github.com/riffty-sh/riffty/commit/f5711ca04ce4ef9c54f718fc2af2750070920945))
* **mcp:** wire java.architecture.forbid from riffty.toml and advertise JS/TS support ([57ab79d](https://github.com/riffty-sh/riffty/commit/57ab79d3cddecb64e1993c01c3c2ebf666479860))
* **pipeline:** implement O(nodes) dispatcher, ImportManagerPort, and 10-pass fixpoint patcher ([c5c3be8](https://github.com/riffty-sh/riffty/commit/c5c3be8bd64cd9c2bb920e8c7c8250555588a0e8))
* **prove:** auto-chain verify --restore -&gt; ab run -&gt; ab verify-report -&gt; efficiency analyze ([35222df](https://github.com/riffty-sh/riffty/commit/35222df92b9cbf9c9701c65928b1225961d6a674))
* **refaster:** P05 add syntactic regex RefasterGuard variants (metavar/file regex) with inline test support ([51d3da7](https://github.com/riffty-sh/riffty/commit/51d3da7dca76d34ccee7fd85e5c0ca666f497c60))
* **refaster:** Q04 add optional lexical comment/string strip for file regex guards ([49b3c80](https://github.com/riffty-sh/riffty/commit/49b3c804bdb803e656736f82b5e00e9914fb9b0e))
* **riffty_ab_core:** add TargetTier, OracleMode, and strict Anti-Potemkin verdict gates ([37669df](https://github.com/riffty-sh/riffty/commit/37669dff6e909833523827c0bebc8ecd88fba312))
* **rules:** add --strict-unique validation with source paths (RSI-P2-04) ([452dc00](https://github.com/riffty-sh/riffty/commit/452dc003ca352a1450442fba52dee134f7f29ed5))
* **rules:** add built-in Python bug rules and conformance regression suite ([0bd11a6](https://github.com/riffty-sh/riffty/commit/0bd11a6a74c233b20d61e7cb7205d0e491233a86))
* **rules:** add inline YAML rule tests, SQLite rule compiler, manifest-driven query, and .riffty/rules auto-discovery ([67107fc](https://github.com/riffty-sh/riffty/commit/67107fc4fd1efdc6aed3486cc7e0505a89bed6c7))
* **rust:** add Language::Rust core, tree-sitter-rust ast-grep, Refaster YAML, and Rust architecture edges ([23deca8](https://github.com/riffty-sh/riffty/commit/23deca8786daf2d1c4e392b7d65a2689752ae316))
* **rust:** add riffty_adapter_rust_fast Tier 1 analyzer with RS-001..RS-010 rules ([e87367f](https://github.com/riffty-sh/riffty/commit/e87367fb0a56fdd9ca6092c3d73720187eeece80))
* **rust:** wire Rust Tier 1 analyzer into fs, verify, CLI, doctor, explain, and MCP ([a9ab285](https://github.com/riffty-sh/riffty/commit/a9ab285142cc6293610fa3ef95a111db7ccf6264))
* **security,license:** Q05 Ed25519 plugins.lock signing & Apache-2.0 colored shim (0 Rust waivers) ([5ef9903](https://github.com/riffty-sh/riffty/commit/5ef9903524530e0ef781d7fcc7ce7695e49b9e0c))
* **stage-1:** unify 7-verb riffty/rfft CLI, fail-closed SHA-256 dispatcher, and L4 wire contracts ([cbf78ec](https://github.com/riffty-sh/riffty/commit/cbf78ec59eca69585c87b2b940ea3c1e8f80da11))
* **stage-2:** forward BYO --api-key-env, harden CWD containment, and add reproducible SHA-256 riffty report ([2d7a980](https://github.com/riffty-sh/riffty/commit/2d7a980c8a422765811e01da47c21b6c830b6ade))
* **stage-3:** wire 1-step approve --resume/--strict, full ancestor dir checks, anti-nesting sentinels, and riffty replay ([e3c9810](https://github.com/riffty-sh/riffty/commit/e3c9810a968d48838862240e85d60285cb3b3f99))
* **stage-4b:** wire live riffty review craft|board via SHA-256 dispatcher, MCP capabilities, PATH sanitization & report polish ([46b6bf7](https://github.com/riffty-sh/riffty/commit/46b6bf729b567393d1eabb2164af8d5dcd2b07f6))
* **stage0:** add AST --test-metrics, runtime namespace, cargo-deny 3-tier license gate & README clarity ([2f246f6](https://github.com/riffty-sh/riffty/commit/2f246f622390cac831e78aaf97550648558eed38))
* **ux:** enable warm Java daemon in MCP/riffty.toml, TTY progress, elapsed timing, and indented ref lines ([6991a28](https://github.com/riffty-sh/riffty/commit/6991a2820bd7049caf9700b3c23c44b5e6cd6284))
* **v0.3.0:** native HTTP infra adapters, hexagonal conformance suite, full packaging & doc sync ([ea47077](https://github.com/riffty-sh/riffty/commit/ea47077fb6abd45db3aaf7b95ee51d5ee2d52865))
* **v0.3.1:** zero-external-setup self-contained bundles with jlink JDK 25 + Leyden AOT ([296e46b](https://github.com/riffty-sh/riffty/commit/296e46b8ec771ff357645ef05fd7c79e5713d619))
* **v0.4.0:** on-demand verified plugin hydration, SHA-256 installers, clean-room release gates & SLSA provenance ([fba6969](https://github.com/riffty-sh/riffty/commit/fba69693eaba9e51433a7950077cee65ce8d5cce))
* **verify:** add separated riffty_verify 5-gate module and riffty verify CLI ([a2c2083](https://github.com/riffty-sh/riffty/commit/a2c2083b9ecb43b0366ef6da4340b8be3ea00822))


### Fixed

* **bug-hunt:** P06 eliminate SWE-sweep & held-out FPs (27-&gt;0) and add general JSTS-SORT-NO-COMPARE-001 ([8427c0e](https://github.com/riffty-sh/riffty/commit/8427c0e36f3365e0651d55ad5cebcc517cb3b28b))
* **ci,release:** fix release.yml secrets-in-if error, bundle NOTICE/THIRD_PARTY_NOTICES, harden jlink vendor check, badge CLI drivers, and fix Rust 1.100 fmt/clippy ([b047dba](https://github.com/riffty-sh/riffty/commit/b047dba92cfa16df0c30197844897df7f208b15e))
* **ci,release:** P02 fmt/clippy green build, musl Alpine JDK 25 jlink & verify-bundle-linux-musl ([6443afb](https://github.com/riffty-sh/riffty/commit/6443afb3e9e7695ae53d53531efcdd35a0533ec9))
* **ci:** commit Java sidecar Error Prone & regex engine sources and build runner jar in CI ([e157d44](https://github.com/riffty-sh/riffty/commit/e157d44aa3511b1f305cf2f9b1caee7ff2e18874))
* **ci:** commit missing pipeline/plugin APIs, resolve clippy warnings, bump CI actions ([9824e9f](https://github.com/riffty-sh/riffty/commit/9824e9f513ee710e06b8095ad2210ecd08d71944))
* **ci:** pass 'licenses bans sources' to cargo-deny-action (avoid duplicate 'check' arg) ([72c81dc](https://github.com/riffty-sh/riffty/commit/72c81dc4baa08dd26ed454b943f00bc8c20fbe37))
* **ci:** use command-arguments input for cargo-deny-action@v2 check subcommand ([2593249](https://github.com/riffty-sh/riffty/commit/2593249d5900d807be5334224c42697e8e965804))
* **jsts:** exclude getFullYear/getUTCFullYear from JSTS-DATE-UTC-CENTURY-TRAP-001 ([9321dec](https://github.com/riffty-sh/riffty/commit/9321decedd25abd201a3543760312c599924ba88))
* **refaster:** fix companion_edits find_matches arg order, add rules test support, and document multi-span recipes ([294267e](https://github.com/riffty-sh/riffty/commit/294267e8e8dd7b9498ec3d7d58733b6921b1dfdc))
* **release:** install binutils (objcopy) in Alpine 3.21 musl jlink container ([b599873](https://github.com/riffty-sh/riffty/commit/b5998735fb2bbeedae681930c3f9899b21ea0455))
* **RFT-015, ty:** distinguish variadic tuples from fixed 1-tuples ([097d856](https://github.com/riffty-sh/riffty/commit/097d856e3d1c95c3ebc7acd00beea494c8acb000)), closes [#6](https://github.com/riffty-sh/riffty/issues/6)
* **windows:** pass Expand-Archive zip paths via env vars in hydrate.rs ([58c0503](https://github.com/riffty-sh/riffty/commit/58c0503d558f24e49cfb6193109fc27aed9f422f))
* **windows:** use .NET ZipFile::ExtractToDirectory to avoid PS7/PS5.1 Expand-Archive module clash ([7d620b8](https://github.com/riffty-sh/riffty/commit/7d620b8017861e5cc65c09bd6c796c248a1317e8))


### Performance

* **cli,python:** Q03 drop xarray --diff 2477ms-&gt;246ms (10.1x) and add --confidence high|all ([6daa8c8](https://github.com/riffty-sh/riffty/commit/6daa8c872f4390c6e3e8a879de09ac0ae2c20934))


### Documentation

* **ab:** mark Milestone 3 complete (24/24 requirements, 9/9 unmodified OSS scenarios PASS) ([ebadf6f](https://github.com/riffty-sh/riffty/commit/ebadf6f3ae969458ad6712b147a2df4ca9a3b3b1))
* add riffty_adapter_plugin and plugins/riffty-java to README workspace tree (resolves L2) ([fd4ec92](https://github.com/riffty-sh/riffty/commit/fd4ec9284c0f569882f04280b7e89a97c125f6a7))
* initialize hexagonal architecture charter, ontology, and affirmation matrix ([9d2df10](https://github.com/riffty-sh/riffty/commit/9d2df10f8aa12c2031a7b9f293aa3fa18b5f10bb))
* realign README to deterministic software remediation and measurable engineering efficiency positioning ([2e4b0cf](https://github.com/riffty-sh/riffty/commit/2e4b0cf6143728c263edf7d04e5315ab8f3d2a0a))
* **rfc:** add zero-config Java 25 plugin architecture RFC ([2b06b0a](https://github.com/riffty-sh/riffty/commit/2b06b0ae152d866a9a5c456b909cc1584993b8e9))

## [Unreleased]

### Added
- **Rust Tier 1 Analyzer (`riffty_adapter_rust_fast`, `RS-001`..`RS-010`)**:
  - Pure-Rust `tree-sitter-rust` Tier 1 analysis covering `RS-001` through `RS-010`, `Language::Rust` core support, `ast-grep` / Refaster YAML rules for Rust, `[[rust.architecture.forbid]]` architecture edges, and 2-pass idempotency / UTF-8 multibyte conformance tests.
- **AI Coding Agent Bootstrap & Expanded MCP Surface (`riffty init --ai`, `riffty_mcp`)**:
  - Added `riffty init --ai` to bootstrap `.mcp.json` and delimited `AGENTS.md` / `CLAUDE.md` guidance plus bundled portable Agent Skill (`skills/riffty-fix/SKILL.md`).
  - Added read-only `riffty_doctor` and `riffty_check` MCP tools alongside `riffty_review_changes` and `riffty_review_capabilities`.
- **Composable Rule Facet Filtering & Strict Validation (`riffty rules query`, `riffty rules validate --strict-unique`)**:
  - Added `--language`, `--intent`, `--effect`, `--confidence`, `--severity`, `--applicability`, `--cwe`, and repeatable `--tag` facet filters to `riffty rules query`, and facet attribute enforcement to `riffty rules validate --strict-unique`.
- **JS/TS Security Built-in Rules (`riffty_adapter_jsts_fast`)**:
  - Added `JSTS-SEC-CFG-GUARD-DOMINANCE-001`, `JSTS-SEC-SANDBOX-SECRET-FILE-001`, and `JSTS-SEC-SPAWN-ENV-SCRUB-001`.
- **Typed `LicenseDistribution` Enum & `L1-LICENSE-DISTRIBUTION` Contract Gate (`riffty_contract`)**:
  - Replaced free-form `String` with `LicenseDistribution` (`open-source` | `proprietary` | `Unknown(String)`) and added structured `L1-LICENSE-DISTRIBUTION` enum + SPDX cross-consistency validation.

## [0.4.2](https://github.com/riffty-sh/riffty/compare/v0.4.1...v0.4.2) (2026-12-05)

### Added
- **Authoritative Official Reference Links on Diagnostics, Reasoning, Explain & SARIF (`helpUri`)**:
  - All 24 built-in Python, Java, and JS/TS rules now include official vendor/specification documentation URLs (e.g., FasterXML Jackson Javadoc for `JAVA-OBJMAP-001`, Oracle JDK Javadocs for `BigDecimal`/`Files`/`HttpClient`/`Pattern`, Python 3 / SQLAlchemy 2.0 / MDN / typescript-eslint docs).
  - Surfaced automatically in CLI text output (`(ref: <url>)`), JSON (`reference_url` and `type_proof.reference_url`), SARIF 2.1.0 (`tool.driver.rules[].helpUri` and `results[].properties.reference_url`), and `riffty explain <RULE>`.
- **Cross-Language Violation Baseline Freezing (`riffty_core::baseline`, `riffty check --baseline` / `--update-baseline`, `baseline` in `riffty.toml`)**:
  - Line-shift-tolerant `(file, rule_id, line_hash, count)` JSON ratcheting that freezes legacy violations across Java, Python, and JS/TS and fails CI only on *new* regressions, while reporting stale entries ready to ratchet out.
- **Full Java FQN Architecture Guardrail Coverage (`JavaAnalyzerEngine.java`, `riffty_pipeline::architecture`)**:
  - Closed the no-import bypass in `[[java.architecture.forbid]]` / `[architecture]` by checking `static-call`, `member-select`, `throws`, `type-arg`, `cast`, `instanceof`, and `method-ref` AST nodes in Tier 2 `javac` (excluding `TypeKind.PACKAGE` selects) plus a single-pass FQN scanner in Tier 1.

## [0.4.1](https://github.com/riffty-sh/riffty/compare/v0.4.0...v0.4.1) (2026-11-23)

### Added
- Add Refaster pack sugar/extends/validation and cross-language architecture engine ([51aff77](https://github.com/riffty-sh/riffty/commit/51aff771b2e994215cb07d7b5d7e2b1bc1bf8724))

## [0.4.0] - 2026-11-23

### Added
- **On-Demand Verified Plugin Hydration (`riffty_adapter_plugin::hydrate`, `riffty plugin`)**:
  - Core install (`riffty`, `riffty_mcp`, `riffty-ab`) is now a lean pure-Rust bundle (~15–20 MB) with Python (Tier 1+2), JS/TS (Tier 1+2), and Java (Tier 1) built in.
  - On first `.java` scan (unless `--offline` / `RIFFTY_OFFLINE=1`), `riffty` automatically downloads `riffty-java-<target>.tar.gz` (self-contained `jlink` JDK 25 + Leyden AOT + Error Prone/Picnic), verifies its SHA-256 checksum before extraction, and atomically caches it in `~/.cache/riffty/plugins/riffty-java/v<version>/`.
  - Added `riffty plugin install java`, `riffty plugin status`, `riffty plugin clean`, and `riffty check --offline` (`RIFFTY_OFFLINE`) for air-gapped CI workflows.
- **Supply-Chain Hardening & Clean-Room Release Verification**:
  - `scripts/install.sh` and `scripts/install.ps1` now verify `.sha256` checksums before extracting.
  - `release.yml` builds Linux `x86_64` on `ubuntu-22.04` (glibc 2.35 compatibility), adds `aarch64-unknown-linux-gnu` (ARM64 Linux), gates publishing behind pre-release `verify-bundle-linux` (bare `debian:bookworm-slim`) and `verify-bundle-macos` (`env -i`) clean-room jobs, emits a CycloneDX SBOM + SLSA Build Provenance (`actions/attest-build-provenance@v2`), and publishes the pre-hydrated Docker image to `ghcr.io/riffty-sh/riffty`.
  - Added `scripts/verify-all.sh` (Build/CI parity) and `docker-smoke` CI job.

## [0.3.1] - 2026-11-23

### Changed
- **100% Zero-External-Setup Bundles (`release.yml`, `Dockerfile`, `install.sh`, `install.ps1`, `homebrew-tap`)**: Every platform release archive, Docker image, and Homebrew install now packages the self-contained `jlink` JDK 25 runtime + Project Leyden AOT cache (`riffty-java/`) alongside `riffty`, `riffty_mcp`, and `riffty-ab`, eliminating any local JDK, Python, or Node.js prerequisite on user machines.
- **Cross-Platform Bundled Runtime Discovery (`riffty_adapter_plugin`)**: Added `riffty-java/` and `libexec/riffty-java/` discovery paths and Windows `runtime/bin/java.exe` support.

## [0.3.0] - 2026-11-23

### Added
- **Multi-Language Remediation Engine**:
  - **Java (`riffty_adapter_java_fast`, `riffty_adapter_plugin`, `plugins/riffty-java`)**: Zero-JVM Tier 1 (`tree-sitter-java`) + Tier 2 semantic sidecar (JDK 25 `javac` `Trees`, Error Prone, Picnic, SHA-256 verification, warm daemon mode, and declarative `[[java.architecture.forbid]]`).
  - **JavaScript / TypeScript (`riffty_adapter_jsts_fast`, `riffty_adapter_tsrs`)**: Pure-Rust Tier 1 (`oxc`) + Tier 2 (`tsrs`) with zero Node.js runtime dependency and `[[jsts.architecture.forbid]]`.
- **Empirical A/B Verification (`riffty_ab_core`, `apps/riffty_ab`)**: `riffty-ab` CLI with alternating `AB/BA` execution, exact Student-t 95% CI, p95/p99/max statistics, JUnit/TAP parsers, tamper guard, and SHA-256 attestation.
- **Infrastructure Efficiency & Cost Intelligence (`riffty_infra_core`, `riffty_adapter_infra`)**: Pure hexagonal core (`serde` + `serde_json` only) with `riffty infra providers` and `riffty efficiency analyze` (`CoreOnly` and `Connected` modes), native Rust `ureq` HTTP adapters for Prometheus & OpenCost (with optional bearer-token auth), Kubernetes HPA, and public pricing (`CostKind::Estimated`).
- **Hexagonal Architecture Conformance Suite (`tests/conformance/tests/architecture_contracts.rs`)**: Automated purity and contract checks covering `riffty_infra_core`, `riffty_ab_core`, native HTTP adapters, Java/JS-TS `LanguageAnalyzerPort` implementations, and fail-closed SHA-256 sidecar verification.

### Changed
- **Packaging & Distribution**: `release.yml`, `Dockerfile`, `scripts/install.sh`, `scripts/install.ps1`, and Homebrew tap now package and install `riffty-ab` and the Java Tier 2 sidecar bundle (`riffty-java-runner.jar` + `riffty-java.sha256`) alongside `riffty` and `riffty_mcp`.
- **CI Hardening**: Added `cargo fmt --all -- --check` gate and Maven test execution in `plugins/riffty-java/build.sh`; untracked and gitignored the 21 MB shaded `riffty-java-runner.jar` from Git history.

## [0.2.0] - 2026-11-16

### Added
- **Driving CLI (`riffty_cli`)**: `riffty check [--fix] [--unsafe-fixes] [--diff] [--rules] [--python-venv] [--format text|json]` and `riffty mcp` subcommands, plus automatic `riffty.toml` / `pyproject.toml` `[tool.riffty]` discovery.
- **Driving MCP Server (`riffty_mcp`)**: Stdio JSON-RPC server (`rmcp`) exposing `riffty_review_changes` with `git diff` baseline suppression and `TypeOraclePort::reverse_dependents` blast-radius expansion.
- **`RFT-302` (`sqlalchemy-legacy-session-query`)**: Compositional SQLAlchemy 1.4 `Session.query(...)` to 2.0 `select(...)` migration guarded by `sqlalchemy.orm.Session` MRO.
- **`R24` Intra-Class Return-Type Inference**: Resolves `self.<attr>(...)` factory return types across class attributes and MROs when method annotations are missing or `Any`.
- **`R05+` `bind_impure_once` Walrus Lowering**: Lowers duplicated impure Refaster metavariables into single-evaluation `(_riffty_<var> := <expr>)` bindings.
- **`ImportManagerPort` Symbol Merging**: Merges new `ImportSpec` symbols into existing `from <module> import ...` statements without duplicate import lines.
- **Release & Distribution**: Multi-platform binary archives, POSIX/PowerShell installers (`riffty-installer.sh`, `riffty-installer.ps1`), and Homebrew tap (`brew install riffty-sh/tap/riffty`).

## [0.1.0] - 2026-11-15

### Added
- **Hexagonal Domain Core (`riffty_core`)**: Pure canonical AST/IR, `CanonicalType` semantic lattice, `TriState`/`Purity`/`Applicability` algebra, UTF-8 `ByteOffset`/`TextRange` surgical edits, and Driven Port contracts.
- **Single-Pass Pipeline (`riffty_pipeline`)**: $O(\text{nodes})$ rule dispatcher, deterministic overlap conflict resolver, bottom-to-top byte patcher, and bounded 10-pass fixpoint loop.
- **Driven Adapters**: `riffty_adapter_fs`, `riffty_adapter_ruff_ast`, `riffty_adapter_ty` (Astral `ty` Salsa DB), `riffty_adapter_ast_grep`, and `riffty_adapter_refaster`.
- **Built-in Bug Checkers (`riffty_rules_builtin`)**: `RFT-004`, `RFT-015`, `RFT-118`, `RFT-119`, `RFT-202`, and `RFT-301` with SciPy #20068 golden conformance tests.

[Unreleased]: https://github.com/riffty-sh/riffty/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/riffty-sh/riffty/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/riffty-sh/riffty/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/riffty-sh/riffty/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/riffty-sh/riffty/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/riffty-sh/riffty/releases/tag/v0.1.0
