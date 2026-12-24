use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

mod commands;
mod config;
mod contract_cmd;
mod dispatcher;
mod infra_cmd;
mod liturgy_report;
mod models_cmd;
mod plugin_cmd;
mod prove_cmd;
mod sarif;
mod verify_cmd;

use clap::{Parser, Subcommand, ValueEnum};
use config::{RifftyTomlConfig, is_excluded};
use riffty_adapter_ast_grep::{AstGrepAdapter, count_test_integrity_ast};
use riffty_adapter_fs::{FsWorkspaceAdapter, WorkspaceResolver};
use riffty_adapter_java_fast::JavaFastAnalyzer;
use riffty_adapter_go_fast::GoFastAnalyzer;
use riffty_adapter_go_semantic::GoSemanticAnalyzer;
use riffty_adapter_zig_fast::ZigFastAnalyzer;
use riffty_adapter_zig_semantic::ZigSemanticAnalyzer;
use riffty_adapter_cpp_fast::CppFastAnalyzer;
use riffty_adapter_cpp_semantic::CppSemanticAnalyzer;
use riffty_adapter_csharp_fast::CSharpFastAnalyzer;
use riffty_adapter_csharp_semantic::{CSharpSemanticAnalyzer, discover_csharp_sidecar_bundle};
use riffty_adapter_rust_fast::RustFastAnalyzer;
use riffty_adapter_plugin::{
    JavaPluginAdapter, discover_java_sidecar_bundle, hydrate_java_sidecar,
};
use riffty_adapter_refaster::{
    JavaRefasterAnalyzer, RefasterYamlRule, RuleFacetFilter, compile_yaml_to_sqlite,
    discover_local_workspace_rule_files, load_rules_from_sqlite_for_workspace,
    query_sqlite_for_workspace, query_sqlite_rules_by_facets, scaffold_rule_yaml, test_yaml_paths,
    validate_yaml_paths_strict,
};
use riffty_adapter_ruff_ast::{RuffAstAdapter, RuffImportAdapter};
use riffty_adapter_tsrs::TsrsSemanticAnalyzer;
use riffty_adapter_ty::{NullTypeOracle, TyOracleAdapter};
use riffty_core::baseline::{BaselineFile, diagnostic_fingerprint};
use riffty_core::{
    AnalysisProvenance, AnalysisTier, ByteOffset, DiffTarget, FileId, GitDiffPort, Language,
    LineIndex, PatchApplierPort, RulePlugin, Severity, TextRange, TypeOraclePort, WorkspaceVfsPort,
};
use riffty_pipeline::{
    AnalyzerRegistry, AppliedFixRecord, DEFAULT_MAX_FIXPOINT_PASSES, PipelineConfig,
    PythonLanguageAnalyzer, RifftyEngine, WorkspaceOrchestrator, evaluate_workspace_architecture,
    render_unified_diff,
};
use riffty_rules_builtin::builtin_rules;
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "riffty",
    version,
    about = "Deterministic polyglot (Python, JS/TS, Java & Rust) bug detector, verification engine & surgical byte-offset remediator",
    after_help = "Secondary Modules (run `riffty <module> --help` for details):\n  OSS (Apache-2.0): prove, models, config, runtime, rules, verify, contract, explain, spec, e2e, govern, review (craft|board), ab, efficiency, infra, report\n  External Drivers (handover.v1 / optional Commercial): ledger, replay (riffty-orchestrator), rsi (riffty-cloud)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    // === 7 Primary Task Verbs (visible in root `--help`) ===
    /// Analyze Python, JS/TS, Java, and Rust files and optionally apply deterministic byte-offset fixes
    Check(CheckArgs),
    /// [handover.v1 driver: riffty-orchestrator (Commercial)] Run bounded autonomous solve loop via `~/.riffty/plugins.lock`
    Solve(SolveArgs),
    /// [handover.v1 driver: riffty-orchestrator (Commercial)] Approve a pending human escalation / seal gate (`AWAITING_HUMAN_SEAL` / `ESCALATE`)
    Approve(ApproveArgs),
    /// [handover.v1 driver: riffty-orchestrator (Commercial)] Resume a paused deterministic pipeline after human approval or Ed25519 seal
    Resume(PassthroughArgs),
    /// Show active pipeline state, language runtimes, and `~/.riffty/plugins.lock` trust status
    Status(StatusArgs),
    /// Inspect workspace root, config, Python/JS/TS/Java analyzer tiers, and runtime environment
    Doctor(DoctorArgs),
    /// Run the unified stdio MCP server exposing deterministic review & governance tools
    Mcp(McpArgs),

    // === Secondary Modules (hidden from root `--help` to keep root <= 7 task verbs) ===
    /// Explain a built-in rule (or list all built-in rules)
    #[command(hide = true)]
    Explain(ExplainArgs),
    /// Initialize repository configuration (e.g. `--ai` for `.mcp.json` + `AGENTS.md` / `CLAUDE.md`)
    #[command(hide = true)]
    Init(InitArgs),
    /// Analyze before/after workload efficiency, SLO compliance, and estimated cloud cost savings
    #[command(hide = true)]
    Efficiency(infra_cmd::EfficiencyArgs),
    /// Inspect registered infrastructure intelligence provider plugins and runtime health
    #[command(hide = true)]
    Infra(infra_cmd::InfraArgs),
    /// Manage on-demand verified language runtime sidecars (`install`, `status`, `clean`, `lock-init`)
    #[command(hide = true, alias = "plugin")]
    Runtime(plugin_cmd::PluginArgs),
    /// Validate declarative Refaster YAML rule packs for duplicates and conflicts
    #[command(hide = true)]
    Rules(RulesArgs),
    /// Deterministically verify whether a candidate issue is a real production bug (5-gate workflow)
    #[command(hide = true)]
    Verify(verify_cmd::VerifyArgs),
    /// Deterministically validate component contracts (`check`, `snapshot`, `schema`)
    #[command(hide = true)]
    Contract(contract_cmd::ContractArgs),
    /// EventStorming v2.0 spec & Ed25519 human seal (`riffty-spec` / `albevs`)
    #[command(hide = true)]
    Spec(PassthroughArgs),
    /// Playwright deterministic E2E & anti-Potemkin verification (`riffty-e2e`)
    #[command(hide = true)]
    E2e(PassthroughArgs),
    /// Ontology-First AFM-xxx affirmation governance (`riffty-governor`)
    #[command(hide = true)]
    Govern(PassthroughArgs),
    /// Complementary two-layer review (`craft` 10 specialists | `board` 9 C-Levels + CEO)
    #[command(hide = true)]
    Review(ReviewArgs),
    /// [Commercial: riffty-cloud] Recursive Skill & System Improvement discovery and isolated verification
    #[command(hide = true)]
    Rsi(PassthroughArgs),
    /// [handover.v1 driver: riffty-orchestrator] Inspect immutable hash-chained audit ledger events
    #[command(hide = true)]
    Ledger(PassthroughArgs),
    /// [handover.v1 driver: riffty-orchestrator (Commercial)] Deterministic Flight Recorder offline replay
    #[command(hide = true)]
    Replay(PassthroughArgs),
    /// Empirical alternating AB/BA comparative benchmarking (unified entry point delegating to `riffty-ab`)
    #[command(
        hide = true,
        long_about = "Empirical alternating AB/BA comparative benchmarking.\n\n`riffty ab` is the unified CLI entry point that delegates directly to the pinned `riffty-ab` binary (`run`, `scan`, `verify-report`, `init`, `attest`, `compare-metrics`, `python-pytest`). You can also invoke `riffty-ab` directly.",
        after_help = "Examples:\n  riffty ab compare-metrics --input metrics_input.json --out-json ab_report.json --out-md ab_report.md\n  riffty ab run ab-case.toml --plan-only\n  riffty ab -- --help   (show full `riffty-ab` subcommand help)"
    )]
    Ab(PassthroughArgs),
    /// Generate deterministic SHA-256 stage liturgy reports (`REPORT.md`, `REPORT.json`, `SHA256SUMS.txt`)
    #[command(hide = true)]
    Report(liturgy_report::ReportArgs),
    /// Manage per-model API keys (`0600 ~/.riffty/secrets.json`), search ready models, and switch the active model
    #[command(hide = true)]
    Models(models_cmd::ModelsArgs),
    /// Manage per-command CLI defaults (`~/.riffty/cli.yml` or `<repo>/.riffty/cli.yml`): `init`, `set`, `show`
    #[command(hide = true)]
    Config(models_cmd::ConfigArgs),
    /// Unified end-to-end proof pipeline (rules validate/test -> 5-gate verify -> AB/BA -> attest -> FinOps efficiency)
    #[command(hide = true)]
    Prove(prove_cmd::ProveArgs),
}

#[derive(Debug, clap::Args)]
struct SolveArgs {
    /// Optional explicit BYO LLM API key env var name permitted through environment scrubbing
    #[arg(long)]
    api_key_env: Option<String>,

    /// Target workspace directory used to enforce out-of-repo lockfile/binary boundaries
    #[arg(long, default_value = ".")]
    workspace: PathBuf,

    /// Arguments forwarded verbatim to the verified out-of-process orchestrator binary
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Debug, clap::Args)]
struct PassthroughArgs {
    /// Target workspace directory used to enforce out-of-repo lockfile/binary boundaries
    #[arg(long, default_value = ".")]
    workspace: PathBuf,

    /// Arguments forwarded verbatim to the verified out-of-process binary
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<String>,
}

#[derive(Debug, clap::Args)]
struct ApproveArgs {
    /// Approval or run ID to approve
    id: String,

    /// Target repository root
    #[arg(long, default_value = ".")]
    repo: PathBuf,

    /// Require `.riffty/seal/spec.seal.json` + `.riffty/seal/spec.seal.sig` and out-of-repo Ed25519 trust store (fail closed with exit 3)
    #[arg(long, default_value_t = false)]
    strict: bool,

    /// Optional explicit human principal (defaults to `$USER` / `$LOGNAME`; `agent:` principals are always rejected)
    #[arg(long, alias = "principal")]
    approved_by: Option<String>,
}

#[derive(Debug, clap::Args)]
struct StatusArgs {
    /// Target repository root
    #[arg(default_value = ".")]
    path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ReviewFormat {
    Json,
    Markdown,
}

impl ReviewFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "markdown",
        }
    }
}

#[derive(Debug, clap::Args)]
struct ReviewArgs {
    #[command(subcommand)]
    layer: ReviewLayerCommand,
}

#[derive(Debug, Subcommand)]
enum ReviewLayerCommand {
    /// Layer 1: 10 operational specialists (Production Readiness Matrix P0-P3)
    Craft {
        /// Target workspace directory
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Review scope (e.g., `implementation`, `architecture`, `release`)
        #[arg(long, default_value = "implementation")]
        scope: String,
        /// Output format (`json` or `markdown`)
        #[arg(long, value_enum)]
        format: Option<ReviewFormat>,
        /// Optional output directory for review artifacts
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Review only git-changed & untracked files plus mapped test files
        #[arg(long)]
        diff: bool,
        /// Optional git base ref for `--diff` (e.g., `HEAD~1`, `main`)
        #[arg(long, alias = "base-ref", value_name = "REF")]
        base: Option<String>,
        /// Optional maximum number of files included in the review snapshot
        #[arg(long, value_name = "N")]
        max_files: Option<usize>,
        /// Additional arguments forwarded verbatim to `riffty-governor review craft`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Layer 2: Independent C-Levels + Validator + CEO Orchestrator
    Board {
        /// Target workspace directory
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Review scope (`architecture`, `implementation`, `release`, or `product-strategy`)
        #[arg(long, default_value = "architecture")]
        scope: String,
        /// Output format (`json` or `markdown`)
        #[arg(long, value_enum)]
        format: Option<ReviewFormat>,
        /// Optional output directory for review artifacts
        #[arg(long)]
        out_dir: Option<PathBuf>,
        /// Review only git-changed & untracked files plus mapped test files
        #[arg(long)]
        diff: bool,
        /// Optional git base ref for `--diff` (e.g., `HEAD~1`, `main`)
        #[arg(long, alias = "base-ref", value_name = "REF")]
        base: Option<String>,
        /// Optional maximum number of files included in the review snapshot
        #[arg(long, value_name = "N")]
        max_files: Option<usize>,
        /// Additional arguments forwarded verbatim to `riffty-governor review board`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Debug, clap::Args)]
struct RulesArgs {
    #[command(subcommand)]
    command: RulesCommand,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RuleLangArg {
    Java,
    Python,
    Jsts,
    Rust,
    Go,
    Csharp,
    Zig,
    Cpp,
}

impl From<RuleLangArg> for Language {
    fn from(value: RuleLangArg) -> Self {
        match value {
            RuleLangArg::Java => Language::Java,
            RuleLangArg::Python => Language::Python,
            RuleLangArg::Jsts => Language::JsTs,
            RuleLangArg::Rust => Language::Rust,
            RuleLangArg::Go => Language::Go,
            RuleLangArg::Csharp => Language::CSharp,
            RuleLangArg::Zig => Language::Zig,
            RuleLangArg::Cpp => Language::Cpp,
        }
    }
}

#[derive(Debug, Subcommand)]
enum RulesCommand {
    /// Validate one or more Refaster YAML files or directories for duplicate IDs and overlapping patterns
    Validate {
        /// YAML rule files or directories to validate (defaults to `commands.riffty.rules.paths` in `cli.yml`)
        paths: Vec<PathBuf>,
        /// Fail closed on any duplicate rule ID, duplicate pattern, conflicting replacement, or missing facet attributes (`intent`, `effect`, `confidence`, `tags`)
        #[arg(long)]
        strict_unique: bool,
    },
    /// Scaffold a new local rule file with inline must_match / must_not_match tests
    New {
        /// Short kebab-case slug for the rule pack (e.g. otel-cardinality)
        slug: String,
        /// Target language (`java`, `python`, `jsts`)
        #[arg(long, value_enum, default_value = "java")]
        lang: RuleLangArg,
        /// Directory to write the YAML file into (defaults to `.riffty/rules`)
        #[arg(long, default_value = ".riffty/rules")]
        out_dir: PathBuf,
    },
    /// Run conflict validation, inline must_match/must_fix/must_not_match tests, and idempotency checks
    Test {
        /// YAML rule files or directories to test (defaults to `commands.riffty.rules.paths` in `cli.yml`)
        paths: Vec<PathBuf>,
    },
    /// Validate, test, and compile YAML rule packs into an indexed SQLite runtime DB (`riffty-rules.db`)
    Compile {
        /// YAML rule files or directories to compile
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Output SQLite database path
        #[arg(long, short = 'o', default_value = "riffty-rules.db")]
        out: PathBuf,
    },
    /// Inspect `pom.xml` / `package.json` / `pyproject.toml` and show which SQLite packs auto-activate,
    /// or filter rules directly by composable facet attributes (`--intent`, `--effect`, `--confidence`, `--tag`, etc.)
    Query {
        /// Path to compiled SQLite rule database (`riffty-rules.db`)
        db: PathBuf,
        /// Workspace directory whose manifests should be inspected
        #[arg(long, default_value = ".")]
        workspace: PathBuf,
        /// Filter by language (`python`, `java`, `jsts`, `rust`)
        #[arg(long)]
        language: Option<String>,
        /// Filter by rule intent (`bug`, `security`, `performance`, `migration`, `reliability`, `architecture`, `style`)
        #[arg(long)]
        intent: Option<String>,
        /// Filter by rule effect (`memory`, `cpu`, `event_loop`, `resource_leak`, `authz`, `injection`, `data_loss`, `bundle_size`, `compatibility`, `correctness`, `maintainability`)
        #[arg(long)]
        effect: Option<String>,
        /// Filter by rule confidence (`high`, `medium`, `low`)
        #[arg(long)]
        confidence: Option<String>,
        /// Filter by rule severity (`error`, `warning`, `info`)
        #[arg(long)]
        severity: Option<String>,
        /// Filter by rule applicability (`safe`, `unsafe`, `manual_only`)
        #[arg(long)]
        applicability: Option<String>,
        /// Filter by CWE identifier (e.g. `CWE-400`)
        #[arg(long)]
        cwe: Option<String>,
        /// Filter by one or more tags (repeatable, AND semantics)
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CheckProfile {
    /// Run all built-in and configured rules (default)
    All,
    /// Focus on correctness/bug/security/perf diagnostics; suppress style noise (e.g. RFT-118)
    BugHunt,
    /// Focus on security diagnostics
    Security,
    /// Focus on performance diagnostics
    Perf,
}

impl CheckProfile {
    fn allows_rule(self, rule_id: &str, rule_name: &str) -> bool {
        let id_upper = rule_id.to_ascii_uppercase();
        if id_upper == "PARSE_ERROR" {
            return true;
        }
        let name_upper = rule_name.to_ascii_uppercase();
        match self {
            Self::All => true,
            Self::BugHunt => {
                !matches!(
                    id_upper.as_str(),
                    "RFT-118" | "RFT-119" | "JSTS-CLONE-001" | "JSTS-DUP-AWAIT-001"
                ) && !matches!(
                    name_upper.as_str(),
                    "WARNINGS-WARN-MISSING-STACKLEVEL" | "WARNINGS-NARROW-SKIP-FILE-PREFIXES"
                )
            }
            Self::Security => {
                const SEC_TOKENS: &[&str] = &[
                    "SEC",
                    "CWE",
                    "XSS",
                    "SQL",
                    "INJECT",
                    "EVAL",
                    "EXEC",
                    "SECRET",
                    "CRYPTO",
                    "SSRF",
                    "TRAVERSAL",
                    "AUTH",
                    "CSRF",
                    "DESER",
                    "SHELL",
                    "CMD",
                    "TAINT",
                    "SECURITY",
                    "SUBPROCESS",
                ];
                SEC_TOKENS
                    .iter()
                    .any(|tok| id_upper.contains(tok) || name_upper.contains(tok))
            }
            Self::Perf => {
                const PERF_TOKENS: &[&str] = &[
                    "PERF",
                    "ALLOC",
                    "REGEX",
                    "LOOP",
                    "COPY",
                    "CLONE",
                    "BLOCKING",
                    "NPLUS1",
                    "CACHE",
                    "PIN",
                    "BIGDEC",
                    "PERFORMANCE",
                ];
                PERF_TOKENS
                    .iter()
                    .any(|tok| id_upper.contains(tok) || name_upper.contains(tok))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ConfidenceLevel {
    /// Emit all diagnostics including heuristic defensive smells (default)
    All,
    /// Emit only high-confidence deterministic bugs (suppresses heuristic Warning/Info smells)
    High,
}

impl ConfidenceLevel {
    fn diagnostic_tier(diag: &riffty_core::Diagnostic) -> &'static str {
        let id_upper = diag.rule_id.to_ascii_uppercase();
        if matches!(
            id_upper.as_str(),
            "PARSE_ERROR" | "F821" | "RFT-004" | "RFT-015" | "RFT-301"
        ) || diag.severity == Severity::Error
        {
            "high"
        } else {
            "medium"
        }
    }

    fn allows_diagnostic(self, diag: &riffty_core::Diagnostic) -> bool {
        match self {
            Self::All => true,
            Self::High => Self::diagnostic_tier(diag) == "high",
        }
    }
}

#[derive(Debug, clap::Args)]
struct CheckArgs {
    /// Target file(s) or workspace director(y/ies) (Python, JS/TS, Java; defaults to `.`)
    #[arg(value_name = "PATHS")]
    paths: Vec<PathBuf>,

    // === Core ===
    /// Automatically apply `Applicability::Safe` byte-offset fixes on disk
    #[arg(long, help_heading = "Core")]
    fix: bool,

    /// With `--fix`, print unified diffs without modifying files on disk (exits 1 if changes pending)
    #[arg(long, help_heading = "Core")]
    dry_run: bool,

    /// Allow `Applicability::Unsafe` fixes when `--fix` is enabled
    #[arg(long, help_heading = "Core")]
    unsafe_fixes: bool,

    /// Output format (`text`, `json`, or `sarif`)
    #[arg(
        long,
        value_enum,
        env = "RIFFTY_FORMAT",
        default_value_t = OutputFormat::Text,
        help_heading = "Core"
    )]
    format: OutputFormat,

    /// Print a compact per-language provenance and per-rule summary table
    #[arg(long, help_heading = "Core")]
    summary: bool,

    // === Diff & Scoping ===
    /// Restrict analysis to git-diff hunks plus `reverse_dependents` callers
    #[arg(long, help_heading = "Diff & Scoping")]
    diff: bool,

    /// With `--diff`, inspect staged (`--cached`) changes instead of unstaged changes
    #[arg(long, help_heading = "Diff & Scoping")]
    staged: bool,

    /// With `--diff --base-ref <REF>`, inspect branch diff `<REF>...HEAD`
    #[arg(long, help_heading = "Diff & Scoping")]
    base_ref: Option<String>,

    /// Freeze legacy violations using a JSON baseline file (only new regressions fail CI)
    #[arg(long, env = "RIFFTY_BASELINE", help_heading = "Diff & Scoping")]
    baseline: Option<PathBuf>,

    /// Write/ratchet current remaining diagnostics into the baseline file and exit 0
    #[arg(long, help_heading = "Diff & Scoping")]
    update_baseline: bool,

    // === Rules & Profiles ===
    /// Rule profile (`all`, `bug-hunt`, `security`, `perf`)
    #[arg(
        long,
        value_enum,
        default_value_t = CheckProfile::All,
        help_heading = "Rules & Profiles"
    )]
    profile: CheckProfile,

    /// Diagnostic confidence tier (`all`, `high`) — `high` suppresses heuristic defensive smells
    #[arg(
        long,
        value_enum,
        default_value_t = ConfidenceLevel::All,
        help_heading = "Rules & Profiles"
    )]
    confidence: ConfidenceLevel,

    /// Refaster declarative YAML ruleset file(s), directories, or SQLite DB (repeatable)
    #[arg(
        long,
        env = "RIFFTY_RULES_PATH",
        value_name = "PATH",
        help_heading = "Rules & Profiles"
    )]
    rules: Vec<PathBuf>,

    // === Advanced / Runtime ===
    /// Fail closed (exit code 2) if any analyzed language degrades below Tier 2 semantic analysis
    #[arg(long, help_heading = "Advanced / Runtime")]
    require_tier2: bool,

    /// Maximum fixpoint convergence passes (1..=10)
    #[arg(
        long,
        env = "RIFFTY_MAX_PASSES",
        default_value_t = DEFAULT_MAX_FIXPOINT_PASSES,
        help_heading = "Advanced / Runtime"
    )]
    max_passes: usize,

    /// Optional Python virtual environment path for third-party `.pyi` stub mounting
    #[arg(long, env = "RIFFTY_PYTHON_VENV", help_heading = "Advanced / Runtime")]
    python_venv: Option<PathBuf>,

    /// Disable semantic type oracle (`NullTypeOracle` syntactic-only fallback)
    #[arg(long, help_heading = "Advanced / Runtime")]
    no_type_oracle: bool,

    /// Disable on-demand network hydration of missing language plugins (air-gapped mode)
    #[arg(long, env = "RIFFTY_OFFLINE", help_heading = "Advanced / Runtime")]
    offline: bool,

    /// Force zero-JVM Java Tier 1 (`tree-sitter-java`) even if Tier 2 `riffty-java` is available
    #[arg(long, help_heading = "Advanced / Runtime")]
    java_tier1_only: bool,

    /// Additional static Java classpath entries (`:` separated) for Tier 2 `riffty-java`
    #[arg(
        long,
        env = "RIFFTY_JAVA_CLASSPATH",
        help_heading = "Advanced / Runtime"
    )]
    java_classpath: Option<String>,

    /// Use Milestone 3 warm Unix-socket JDK 25 daemon for interactive sub-100ms Java Tier 2 analysis
    #[arg(long, env = "RIFFTY_JAVA_DAEMON", help_heading = "Advanced / Runtime")]
    java_daemon: bool,

    /// Custom Unix domain socket path for `--java-daemon`
    #[arg(
        long,
        env = "RIFFTY_JAVA_DAEMON_SOCKET",
        help_heading = "Advanced / Runtime"
    )]
    java_daemon_socket: Option<PathBuf>,

    /// Opt-in Level-1 build-tool classpath resolution (`mvn -o dependency:build-classpath`); never enabled in MCP
    #[arg(long, help_heading = "Advanced / Runtime")]
    allow_build_tool: bool,

    /// Emit AST-based test assertion & skip counts as JSON (Anti-Cheat Gate 0 helper)
    #[arg(long, help_heading = "Advanced / Runtime")]
    test_metrics: bool,
}

#[derive(Debug, clap::Args)]
struct ExplainArgs {
    /// Rule ID or slug to explain (e.g., `JAVA-BIGDEC-001`, `RFT-118`)
    rule: Option<String>,

    /// List all built-in Python, JS/TS, and Java rules
    #[arg(long)]
    list: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum DoctorFormat {
    Text,
    Json,
}

#[derive(Debug, clap::Args)]
struct InitArgs {
    /// Target repository directory (defaults to current directory)
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Generate `.mcp.json` and append/create `AGENTS.md` (and `CLAUDE.md` if present) for AI coding agents
    #[arg(long)]
    ai: bool,
    /// Overwrite existing `.mcp.json` if it is malformed or needs resetting
    #[arg(long)]
    force: bool,
}

#[derive(Debug, clap::Args)]
struct DoctorArgs {
    /// Target file or workspace directory to inspect
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output format (`text` or `json`)
    #[arg(long, value_enum, default_value_t = DoctorFormat::Text)]
    format: DoctorFormat,
}

#[derive(Debug, clap::Args)]
struct McpArgs {
    /// Default workspace root directory for `riffty_review_changes`
    #[arg(long, env = "RIFFTY_WORKSPACE_ROOT")]
    workspace: Option<PathBuf>,

    /// Optional Refaster declarative YAML ruleset file
    #[arg(long, env = "RIFFTY_RULES_PATH")]
    rules: Option<PathBuf>,

    /// Optional Python virtual environment path for third-party `.pyi` stub mounting
    #[arg(long, env = "RIFFTY_PYTHON_VENV")]
    python_venv: Option<PathBuf>,
}

#[derive(Debug, Serialize)]
pub(crate) struct JsonDiagnosticEntry {
    file: String,
    line: u32,
    column: u32,
    rule_id: String,
    rule_name: String,
    severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    confidence: Option<String>,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    applicability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggested_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reference_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    type_proof: Option<serde_json::Value>,
}

#[derive(Debug, Serialize)]
struct JsonCheckReport {
    files_checked: usize,
    elapsed_ms: u64,
    auto_healed_count: usize,
    diagnostics_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_suppressed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_stale: Option<usize>,
    dry_run: bool,
    provenance: Vec<AnalysisProvenance>,
    auto_healed: Vec<AppliedFixRecord>,
    diagnostics: Vec<JsonDiagnosticEntry>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Check(args) => match run_check(args) {
            Ok(has_blocking) => {
                if has_blocking {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(err) => {
                eprintln!("riffty error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Explain(args) => match commands::run_explain(args.rule.as_deref(), args.list) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("riffty explain error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Init(args) => {
            if !args.ai {
                eprintln!(
                    "riffty init: specify `--ai` to generate `.mcp.json` and `AGENTS.md` / `CLAUDE.md` agent rules"
                );
                return ExitCode::from(2);
            }
            match commands::run_init_ai(&args.path, args.force) {
                Ok(actions) => {
                    println!("riffty init --ai completed:");
                    for action in actions {
                        println!("  - {action}");
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("riffty init error: {err}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Doctor(args) => {
            match commands::run_doctor(&args.path, matches!(args.format, DoctorFormat::Json)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("riffty doctor error: {err}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Mcp(args) => {
            let root = args
                .workspace
                .or_else(|| std::env::current_dir().ok())
                .unwrap_or_else(|| PathBuf::from("."));
            let toml_cfg = match RifftyTomlConfig::discover(&root) {
                Ok(cfg) => cfg,
                Err(err) => {
                    eprintln!("riffty config error: {err}");
                    return ExitCode::from(2);
                }
            };
            let effective_rules = args.rules.or(toml_cfg.rules);
            let effective_venv = args.python_venv.or(toml_cfg.python_venv);
            if let Err(err) =
                riffty_mcp::run_stdio_server_with_venv(root, effective_rules, effective_venv).await
            {
                eprintln!("riffty mcp error: {err}");
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
        Commands::Efficiency(args) => match infra_cmd::run_efficiency(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("riffty efficiency error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Infra(args) => match infra_cmd::run_infra(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("riffty infra error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Runtime(args) => match plugin_cmd::run_plugin(args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("riffty runtime error: {err}");
                ExitCode::from(2)
            }
        },
        Commands::Solve(args) => {
            let forward = build_solve_forward_args(&args);
            dispatcher::dispatch_locked_plugin(
                "solve",
                &forward,
                &args.workspace,
                args.api_key_env.as_deref(),
            )
        }
        Commands::Resume(args) => {
            dispatcher::dispatch_locked_plugin("resume", &args.args, &args.workspace, None)
        }
        Commands::Approve(args) => {
            let ws_root = WorkspaceResolver::resolve(&args.repo).root;
            let tty_verified = std::io::stdin().is_terminal();
            let principal = resolve_approval_principal(args.approved_by.as_deref());
            let trusted_keys_dir = resolve_trusted_keys_dir();
            match validate_and_persist_approval_strict(
                &ws_root,
                &args.id,
                tty_verified,
                &principal,
                args.strict,
                trusted_keys_dir.as_deref(),
            ) {
                Ok(_approval_path) => {
                    let forward_args =
                        build_approve_resume_forward_args(&ws_root, &args.id, args.strict);
                    dispatcher::dispatch_locked_plugin("resume", &forward_args, &ws_root, None)
                }
                Err(err) => {
                    eprintln!("{}", err.message());
                    ExitCode::from(err.exit_code())
                }
            }
        }
        Commands::Status(args) => {
            println!("riffty v{} unified status", env!("CARGO_PKG_VERSION"));
            let ws_root = WorkspaceResolver::resolve(&args.path).root;
            println!("  workspace:    {}", ws_root.display());
            let state_dir = if ws_root.join(".riffty").is_dir() {
                ws_root.join(".riffty")
            } else if ws_root.join(".riffter").is_dir() {
                ws_root.join(".riffter")
            } else {
                ws_root.join(".riffty")
            };
            println!(
                "  state_dir:    {} ({})",
                state_dir.display(),
                if state_dir.is_dir() {
                    "present"
                } else {
                    "not initialized"
                }
            );
            let mut lock_ok = true;
            match dispatcher::default_lockfile_path() {
                Ok(lock_path) => {
                    match dispatcher::verify_all_locked_plugins_with_signature(&lock_path, &ws_root)
                    {
                        Ok((verified, failures, sig_status)) => {
                            let sig_label = match sig_status {
                                dispatcher::LockSignatureStatus::Verified {
                                    key_source,
                                    fingerprint,
                                } => format!(
                                    "Ed25519 VERIFIED ({fingerprint}, key={})",
                                    key_source.display()
                                ),
                                dispatcher::LockSignatureStatus::Unsigned => {
                                    "Ed25519 UNSIGNED".to_string()
                                }
                            };
                            if failures.is_empty() {
                                println!(
                                    "  plugins.lock: {} ({verified} pinned binary/binaries SHA-256 verified out-of-repo; {sig_label})",
                                    lock_path.display()
                                );
                            } else {
                                lock_ok = false;
                                println!(
                                    "  plugins.lock: INTEGRITY_FAILURE ({verified} verified, {} failed; {sig_label})",
                                    failures.len()
                                );
                                for f in failures {
                                    eprintln!("    - {f}");
                                }
                            }
                        }
                        Err(err) => {
                            lock_ok = false;
                            println!("  plugins.lock: UNVERIFIED ({err})");
                        }
                    }
                }
                Err(err) => {
                    lock_ok = false;
                    println!("  plugins.lock: UNAVAILABLE ({err})");
                }
            }
            let _ = plugin_cmd::run_plugin(plugin_cmd::PluginArgs {
                command: plugin_cmd::PluginSubcommand::Status,
            });
            if lock_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(dispatcher::EXIT_REJECT)
            }
        }
        Commands::Spec(args) => {
            dispatcher::dispatch_locked_plugin("spec", &args.args, &args.workspace, None)
        }
        Commands::E2e(args) => {
            dispatcher::dispatch_locked_plugin("e2e", &args.args, &args.workspace, None)
        }
        Commands::Govern(args) => {
            dispatcher::dispatch_locked_plugin("govern", &args.args, &args.workspace, None)
        }
        Commands::Review(args) => {
            let (layer, workspace, scope, format, out_dir, diff, base, max_files, extra_args) =
                match args.layer {
                    ReviewLayerCommand::Craft {
                        workspace,
                        scope,
                        format,
                        out_dir,
                        diff,
                        base,
                        max_files,
                        args,
                    } => (
                        "craft", workspace, scope, format, out_dir, diff, base, max_files, args,
                    ),
                    ReviewLayerCommand::Board {
                        workspace,
                        scope,
                        format,
                        out_dir,
                        diff,
                        base,
                        max_files,
                        args,
                    } => (
                        "board", workspace, scope, format, out_dir, diff, base, max_files, args,
                    ),
                };
            let ws_root = workspace
                .canonicalize()
                .unwrap_or_else(|_| workspace.clone());
            match build_review_forward_args(
                layer,
                &ws_root,
                &scope,
                format,
                out_dir.as_deref(),
                diff,
                base.as_deref(),
                max_files,
                &extra_args,
            ) {
                Ok(forward_args) => {
                    dispatcher::dispatch_locked_plugin("review", &forward_args, &ws_root, None)
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::from(2)
                }
            }
        }
        Commands::Rsi(args) => {
            dispatcher::dispatch_locked_plugin("rsi", &args.args, &args.workspace, None)
        }
        Commands::Ledger(args) => {
            dispatcher::dispatch_locked_plugin("ledger", &args.args, &args.workspace, None)
        }
        Commands::Replay(args) => {
            dispatcher::dispatch_locked_plugin("replay", &args.args, &args.workspace, None)
        }
        Commands::Ab(args) => {
            dispatcher::dispatch_locked_plugin("ab", &args.args, &args.workspace, None)
        }
        Commands::Report(args) => liturgy_report::run_report(args),
        Commands::Models(args) => models_cmd::run_models(args),
        Commands::Config(args) => models_cmd::run_config(args),
        Commands::Prove(args) => prove_cmd::run_prove(args),
        Commands::Verify(args) => verify_cmd::run_verify(args),
        Commands::Contract(args) => contract_cmd::run_contract(args),
        Commands::Rules(args) => match args.command {
            RulesCommand::Validate {
                mut paths,
                mut strict_unique,
            } => {
                let rcfg = models_cmd::load_cli_command_defaults("riffty.rules", None);
                if paths.is_empty() {
                    paths = models_cmd::cfg_path_list(&rcfg, "paths");
                    if paths.is_empty() {
                        paths = models_cmd::cfg_path_list(&rcfg, "rules");
                    }
                }
                if !strict_unique && models_cmd::cfg_bool(&rcfg, "strict_unique").unwrap_or(false) {
                    strict_unique = true;
                }
                if paths.is_empty() {
                    eprintln!("riffty rules validate error: pass one or more YAML paths or set `rules.paths` in ~/.riffty/cli.yml");
                    return ExitCode::from(2);
                }
                match validate_yaml_paths_strict(&paths, strict_unique) {
                Ok((count, issues)) => {
                    if issues.is_empty() {
                        if strict_unique {
                            println!(
                                "riffty rules validate --strict-unique: OK ({count} rules checked, 0 issue(s))"
                            );
                        } else {
                            println!("riffty rules validate: OK ({count} rules checked, 0 issues)");
                        }
                        ExitCode::SUCCESS
                    } else {
                        for issue in &issues {
                            match (&issue.source_path, &issue.other_source_path) {
                                (Some(src), Some(other)) => {
                                    eprintln!(
                                        "[{:?}] {} ({} vs {}): {}",
                                        issue.kind,
                                        issue.rule_id,
                                        src.display(),
                                        other.display(),
                                        issue.detail
                                    );
                                }
                                (Some(src), None) => {
                                    eprintln!(
                                        "[{:?}] {} ({}): {}",
                                        issue.kind,
                                        issue.rule_id,
                                        src.display(),
                                        issue.detail
                                    );
                                }
                                _ => {
                                    eprintln!(
                                        "[{:?}] {}: {}",
                                        issue.kind, issue.rule_id, issue.detail
                                    );
                                }
                            }
                        }
                        if strict_unique {
                            eprintln!(
                                "riffty rules validate --strict-unique: FAILED ({count} rules checked, {} issue(s))",
                                issues.len()
                            );
                        } else {
                            eprintln!(
                                "riffty rules validate: FAILED ({count} rules checked, {} issue(s))",
                                issues.len()
                            );
                        }
                        ExitCode::from(1)
                    }
                }
                Err(err) => {
                    eprintln!("riffty rules validate error: {err}");
                    ExitCode::from(2)
                }
            }
            }
            RulesCommand::New {
                slug,
                lang,
                out_dir,
            } => {
                if let Err(err) = std::fs::create_dir_all(&out_dir) {
                    eprintln!(
                        "riffty rules new error: failed to create `{}`: {err}",
                        out_dir.display()
                    );
                    return ExitCode::from(2);
                }
                let file_path = out_dir.join(format!("{slug}.yml"));
                let content = scaffold_rule_yaml(&slug, lang.into());
                match std::fs::write(&file_path, content) {
                    Ok(()) => {
                        println!("Created {}", file_path.display());
                        println!(
                            "Run `riffty rules test {}` to verify inline tests.",
                            file_path.display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!(
                            "riffty rules new error: failed to write `{}`: {err}",
                            file_path.display()
                        );
                        ExitCode::from(2)
                    }
                }
            }
            RulesCommand::Test { mut paths } => {
                if paths.is_empty() {
                    let rcfg = models_cmd::load_cli_command_defaults("riffty.rules", None);
                    paths = models_cmd::cfg_path_list(&rcfg, "paths");
                    if paths.is_empty() {
                        paths = models_cmd::cfg_path_list(&rcfg, "rules");
                    }
                }
                if paths.is_empty() {
                    eprintln!("riffty rules test error: pass one or more YAML paths or set `rules.paths` in ~/.riffty/cli.yml");
                    return ExitCode::from(2);
                }
                match test_yaml_paths(&paths) {
                Ok(summary) => {
                    if summary.failures.is_empty() {
                        println!(
                            "riffty rules test: PASS ({} rules checked, {} inline test case(s), 0 failures)",
                            summary.rules_checked, summary.inline_cases_executed
                        );
                        ExitCode::SUCCESS
                    } else {
                        for f in &summary.failures {
                            eprintln!("[{}] {}: {}", f.case_kind, f.rule_id, f.detail);
                        }
                        eprintln!(
                            "riffty rules test: FAILED ({} rules checked, {} inline case(s), {} failure(s))",
                            summary.rules_checked,
                            summary.inline_cases_executed,
                            summary.failures.len()
                        );
                        ExitCode::from(1)
                    }
                }
                Err(err) => {
                    eprintln!("riffty rules test error: {err}");
                    ExitCode::from(2)
                }
            }
            }
            RulesCommand::Compile { paths, out } => match compile_yaml_to_sqlite(&paths, &out) {
                Ok(summary) => {
                    println!(
                        "riffty rules compile: OK -> {} (packs={}, rules={}, dep_predicates={}, sha256={})",
                        summary.output_path.display(),
                        summary.packs,
                        summary.rules,
                        summary.dependency_predicates,
                        summary.db_sha256
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("riffty rules compile error: {err}");
                    ExitCode::from(1)
                }
            },
            RulesCommand::Query {
                db,
                workspace,
                language,
                intent,
                effect,
                confidence,
                severity,
                applicability,
                cwe,
                tags,
                json,
            } => {
                let facet_filter = RuleFacetFilter {
                    language,
                    intent,
                    effect,
                    confidence,
                    severity,
                    applicability,
                    cwe,
                    tags,
                };
                if !facet_filter.is_empty() {
                    match query_sqlite_rules_by_facets(&db, &facet_filter) {
                        Ok(rules) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&rules)
                                        .unwrap_or_else(|_| "[]".to_string())
                                );
                            } else {
                                println!(
                                    "riffty rules query (facets): matched {} rule(s)",
                                    rules.len()
                                );
                                for r in &rules {
                                    println!(
                                        "    - {} (lang={:?}, intent={}, effect={}, confidence={}, tags={:?})",
                                        r.id,
                                        r.language,
                                        r.intent.map(|v| v.as_str()).unwrap_or("-"),
                                        r.effect.map(|v| v.as_str()).unwrap_or("-"),
                                        r.confidence.map(|v| v.as_str()).unwrap_or("-"),
                                        r.tags
                                    );
                                }
                            }
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("riffty rules query error: {err}");
                            ExitCode::from(2)
                        }
                    }
                } else {
                    match query_sqlite_for_workspace(&db, &workspace) {
                        Ok(res) => {
                            if json {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&res)
                                        .unwrap_or_else(|_| "{}".to_string())
                                );
                            } else {
                                println!(
                                    "riffty rules query: matched {}/{} pack(s), activated {}/{} rule(s) in {} µs",
                                    res.matched_packs.len(),
                                    res.total_packs_in_db,
                                    res.activated_rules.len(),
                                    res.total_rules_in_db,
                                    res.elapsed_us
                                );
                                println!(
                                    "  Manifest deps: maven={}, npm={}, pypi={}",
                                    res.manifest.maven_deps.len(),
                                    res.manifest.npm_deps.len(),
                                    res.manifest.pypi_deps.len()
                                );
                                println!("  Activated packs: {:?}", res.matched_packs);
                                for r in &res.activated_rules {
                                    println!(
                                        "    - {} ({:?}, {:?}, intent={}, effect={}, confidence={})",
                                        r.id,
                                        r.language,
                                        r.applicability,
                                        r.intent.map(|v| v.as_str()).unwrap_or("-"),
                                        r.effect.map(|v| v.as_str()).unwrap_or("-"),
                                        r.confidence.map(|v| v.as_str()).unwrap_or("-")
                                    );
                                }
                            }
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("riffty rules query error: {err}");
                            ExitCode::from(2)
                        }
                    }
                }
            }
        },
    }
}

fn run_check(mut args: CheckArgs) -> Result<bool, String> {
    let pre_cli_cfg = models_cmd::load_cli_command_defaults("riffty.check", None);
    let effective_paths: Vec<PathBuf> = if !args.paths.is_empty() {
        args.paths.clone()
    } else {
        let cfg_paths = models_cmd::cfg_path_list(&pre_cli_cfg, "paths");
        if !cfg_paths.is_empty() {
            cfg_paths
        } else if let Some(repo) = models_cmd::cfg_path(&pre_cli_cfg, "repo") {
            vec![repo]
        } else {
            vec![PathBuf::from(".")]
        }
    };
    if args.test_metrics {
        return run_test_metrics_ast(&effective_paths);
    }
    let started_at = Instant::now();
    let resolved_ws = WorkspaceResolver::resolve(&effective_paths[0]);
    let workspace_root_dir: &Path = &resolved_ws.root;
    let cli_cfg = models_cmd::load_cli_command_defaults("riffty.check", Some(workspace_root_dir));
    if !args.offline && models_cmd::cfg_bool(&cli_cfg, "offline").unwrap_or(false) {
        args.offline = true;
    }
    let toml_cfg = RifftyTomlConfig::discover(workspace_root_dir)?;
    let effective_python_venv = args.python_venv.or_else(|| toml_cfg.python_venv.clone());
    let effective_rules: Vec<PathBuf> = if !args.rules.is_empty() {
        args.rules
    } else if let Some(ref cfg_rules) = toml_cfg.rules {
        vec![cfg_rules.clone()]
    } else {
        models_cmd::cfg_path_list(&cli_cfg, "rules")
    };
    let effective_baseline: Option<PathBuf> = args
        .baseline
        .or_else(|| {
            toml_cfg.baseline.as_ref().map(|p| {
                if p.is_absolute() {
                    p.clone()
                } else {
                    workspace_root_dir.join(p)
                }
            })
        })
        .or_else(|| {
            if args.update_baseline {
                Some(workspace_root_dir.join(".riffty-baseline.json"))
            } else {
                None
            }
        });

    let fs_adapter = FsWorkspaceAdapter;
    let parser = RuffAstAdapter;
    let import_mgr = RuffImportAdapter;
    let matcher = AstGrepAdapter;
    let ty_oracle = TyOracleAdapter::with_venv(effective_python_venv);
    let null_oracle = NullTypeOracle;
    let (oracle, py_tier, py_detail): (&dyn TypeOraclePort, AnalysisTier, Option<String>) =
        if args.no_type_oracle {
            (
                &null_oracle,
                AnalysisTier::Tier1Syntactic,
                Some("ruff-ast (syntactic only)".to_string()),
            )
        } else {
            (
                &ty_oracle,
                AnalysisTier::Tier2Semantic,
                Some("ruff-ast + ty".to_string()),
            )
        };

    let mut rules: Vec<Box<dyn RulePlugin>> = builtin_rules();
    if !args.no_type_oracle {
        rules.push(Box::new(ty_oracle.undefined_name_rule()));
    }
    let mut jsts_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut java_yaml_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut rust_yaml_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut go_yaml_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut csharp_yaml_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut zig_yaml_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut cpp_yaml_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut rules_paths: Vec<PathBuf> = Vec::new();
    load_rules_from_inputs(
        &effective_rules,
        workspace_root_dir,
        &mut rules,
        &mut jsts_rules,
        &mut java_yaml_rules,
        &mut rust_yaml_rules,
        &mut go_yaml_rules,
        &mut csharp_yaml_rules,
        &mut zig_yaml_rules,
        &mut cpp_yaml_rules,
        &mut rules_paths,
    )?;

    // Filter Python rules up front for `--profile` so suppressed rules do not emit diagnostics or edits.
    if args.profile != CheckProfile::All {
        rules.retain(|r| args.profile.allows_rule(r.id(), ""));
    }

    let mut registry = AnalyzerRegistry::new();
    registry.register(PythonLanguageAnalyzer {
        engine: RifftyEngine {
            parser: &parser,
            oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        },
        tier: py_tier,
        runtime_detail: py_detail,
    });

    let mut all_extensions: Vec<&'static str> = vec![
        "py", "java", "rs", "go", "cs", "zig", "zon", "cpp", "cc", "cxx", "hpp", "hh", "hxx",
    ];
    all_extensions.extend_from_slice(Language::JSTS_EXTENSIONS);

    // RSI-P0-01: In `--diff` mode, resolve changed + untracked files BEFORE walking the workspace
    // so `--diff` is O(delta) (< 1s on 5k+ file repos, < 5ms on clean tree).
    let (mut workspace_files, precomputed_diff_entries) = if args.diff {
        let diff_target = if let Some(base_ref) = &args.base_ref {
            DiffTarget::BranchDiff {
                base_ref: base_ref.clone(),
            }
        } else if args.staged {
            DiffTarget::Staged
        } else {
            DiffTarget::Unstaged
        };

        let raw_diff_entries = fs_adapter.touched_ranges(workspace_root_dir, &diff_target)?;
        let canonical_ws_root = workspace_root_dir
            .canonicalize()
            .unwrap_or_else(|_| workspace_root_dir.to_path_buf());
        let canonical_targets: Vec<PathBuf> = effective_paths
            .iter()
            .map(|p| {
                let abs = if p.is_absolute() {
                    p.clone()
                } else {
                    std::env::current_dir()
                        .map(|cwd| cwd.join(p))
                        .unwrap_or_else(|_| p.clone())
                };
                abs.canonicalize().unwrap_or(abs)
            })
            .collect();

        let filtered_entries: Vec<riffty_core::FileDiffRanges> = raw_diff_entries
            .into_iter()
            .filter(|entry| {
                let rel_str = normalize_rel(&entry.relative_path.to_string_lossy());
                if !toml_cfg.exclude.is_empty() && is_excluded(&rel_str, &toml_cfg.exclude) {
                    return false;
                }
                let abs_entry = canonical_ws_root.join(&entry.relative_path);
                let canon_entry = abs_entry.canonicalize().unwrap_or(abs_entry);
                canonical_targets
                    .iter()
                    .any(|t| canon_entry == *t || canon_entry.starts_with(t))
            })
            .collect();

        let delta_rel_paths: Vec<PathBuf> = filtered_entries
            .iter()
            .map(|e| e.relative_path.clone())
            .collect();
        let files = if delta_rel_paths.is_empty() {
            Vec::new()
        } else {
            fs_adapter.load_specific_files(workspace_root_dir, &delta_rel_paths, &all_extensions)?
        };
        (files, Some(filtered_entries))
    } else if effective_paths.len() == 1 {
        let files = fs_adapter.discover_files(&effective_paths[0], &all_extensions)?;
        (files, None)
    } else {
        let canonical_ws_root = workspace_root_dir
            .canonicalize()
            .unwrap_or_else(|_| workspace_root_dir.to_path_buf());
        let mut seen = std::collections::HashSet::new();
        let mut merged = Vec::new();
        for p in &effective_paths {
            for mut wf in fs_adapter.discover_files(p, &all_extensions)? {
                let canon = wf.path.canonicalize().unwrap_or_else(|_| wf.path.clone());
                if seen.insert(canon.clone()) {
                    if let Ok(rel) = canon.strip_prefix(&canonical_ws_root) {
                        wf.relative_path = rel.to_string_lossy().replace('\\', "/");
                    }
                    wf.file_id = FileId((merged.len() + 1) as u32);
                    merged.push(wf);
                }
            }
        }
        (merged, None)
    };
    if !toml_cfg.exclude.is_empty() {
        workspace_files.retain(|wf| !is_excluded(&wf.relative_path, &toml_cfg.exclude));
    }
    let has_java_files = workspace_files
        .iter()
        .any(|wf| wf.relative_path.ends_with(".java"));

    let resolved_java_bundle = if !args.java_tier1_only && has_java_files {
        match discover_java_sidecar_bundle() {
            Some(bundle) => Some(bundle),
            None if !args.offline => {
                let version = env!("CARGO_PKG_VERSION");
                eprintln!(
                    "riffty: Java files detected — hydrating verified riffty-java v{version} runtime (one-time)..."
                );
                match hydrate_java_sidecar(version, false) {
                    Ok(bundle) => Some(bundle),
                    Err(err) => {
                        eprintln!(
                            "riffty: warning: failed to hydrate riffty-java v{version} ({err}); falling back to Tier 1"
                        );
                        None
                    }
                }
            }
            None => None,
        }
    } else {
        None
    };

    if let Some(bundle) = resolved_java_bundle {
        let extra_classpath: Vec<String> = args
            .java_classpath
            .as_deref()
            .map(|cp| {
                cp.split([':', ';'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let effective_java_daemon =
            args.java_daemon || toml_cfg.java_daemon || toml_cfg.java.daemon;
        let effective_daemon_socket = args.java_daemon_socket.clone().or_else(|| {
            if effective_java_daemon {
                Some(std::env::temp_dir().join(format!(
                    "riffty-java-daemon-v{}.sock",
                    env!("CARGO_PKG_VERSION")
                )))
            } else {
                None
            }
        });
        registry.register(JavaPluginAdapter {
            bundle,
            extra_classpath,
            use_daemon: effective_java_daemon,
            daemon_socket: effective_daemon_socket,
            architecture_forbid: toml_cfg.java.architecture.forbid.clone(),
            allow_build_tool: args.allow_build_tool,
        });
    } else {
        registry.register(JavaFastAnalyzer);
    }
    if !java_yaml_rules.is_empty() {
        registry.register(JavaRefasterAnalyzer {
            rules: java_yaml_rules,
        });
    }

    registry.register(TsrsSemanticAnalyzer {
        refaster_rules: jsts_rules,
        tier1_only: args.no_type_oracle,
        architecture_forbid: toml_cfg.jsts.architecture.forbid.clone(),
    });

    registry.register(RustFastAnalyzer::with_refaster_rules(rust_yaml_rules));
    if !args.no_type_oracle
        && let Some(go_runner_bin) = GoSemanticAnalyzer::discover_runner_binary()
    {
        registry.register(GoSemanticAnalyzer::new(
            Some(go_runner_bin),
            None,
            go_yaml_rules,
        ));
    } else {
        registry.register(GoFastAnalyzer::with_refaster_rules(go_yaml_rules));
    }
    if !args.no_type_oracle
        && let Some(cs_bundle) = discover_csharp_sidecar_bundle()
    {
        registry.register(CSharpSemanticAnalyzer::new(
            Some(cs_bundle),
            csharp_yaml_rules,
        ));
    } else {
        registry.register(CSharpFastAnalyzer::with_refaster_rules(csharp_yaml_rules));
    }
    if !args.no_type_oracle
        && let Some(zig_runner_bin) = ZigSemanticAnalyzer::discover_runner_binary()
    {
        registry.register(ZigSemanticAnalyzer::new(
            Some(zig_runner_bin),
            None,
            zig_yaml_rules,
        ));
    } else {
        registry.register(ZigFastAnalyzer::with_refaster_rules(zig_yaml_rules));
    }
    if !args.no_type_oracle
        && let Some(cpp_runner_bin) = CppSemanticAnalyzer::discover_runner_binary()
    {
        registry.register(CppSemanticAnalyzer::new(
            Some(cpp_runner_bin),
            None,
            cpp_yaml_rules,
        ));
    } else {
        registry.register(CppFastAnalyzer::with_refaster_rules(cpp_yaml_rules));
    }

    let scoped_ranges = if let Some(diff_entries) = precomputed_diff_entries {
        let path_to_id: HashMap<String, FileId> = workspace_files
            .iter()
            .map(|wf| (normalize_rel(&wf.relative_path), wf.file_id))
            .collect();

        let mut map: HashMap<FileId, Vec<TextRange>> = HashMap::new();
        for entry in &diff_entries {
            let key = normalize_rel(&entry.relative_path.to_string_lossy());
            if let Some(&fid) = path_to_id.get(&key) {
                map.entry(fid)
                    .or_default()
                    .extend(entry.touched_ranges.iter().copied());
            }
        }

        if !map.is_empty() {
            let snapshot = map.clone();
            for analyzer in registry.analyzers() {
                for (dep_fid, dep_range) in
                    analyzer.reverse_dependents(workspace_root_dir, &workspace_files, &snapshot)
                {
                    map.entry(dep_fid).or_default().push(dep_range);
                }
            }
        }
        Some(map)
    } else {
        None
    };

    let show_tty_progress = matches!(args.format, OutputFormat::Text)
        && std::io::stderr().is_terminal()
        && workspace_files.len() >= 100;
    if show_tty_progress {
        let _ = write!(
            std::io::stderr(),
            "\rriffty: analyzing {} file(s)...",
            workspace_files.len()
        );
        let _ = std::io::stderr().flush();
    }

    let orchestrator = WorkspaceOrchestrator {
        registry: &registry,
    };
    let mut run_output = orchestrator.run(
        workspace_root_dir,
        &workspace_files,
        &rules_paths,
        PipelineConfig {
            apply_fixes: args.fix,
            allow_unsafe_fixes: args.fix && args.unsafe_fixes,
            max_passes: args.max_passes,
        },
        scoped_ranges.as_ref(),
    )?;

    let arch_cfg = toml_cfg.merged_architecture_config();
    if !arch_cfg.is_empty() {
        let arch_diags = evaluate_workspace_architecture(&arch_cfg, &workspace_files, &[]);
        if !arch_diags.is_empty() {
            let mut by_file: HashMap<FileId, Vec<riffty_core::Diagnostic>> = HashMap::new();
            for d in arch_diags {
                by_file.entry(d.file_id).or_default().push(d);
            }
            for res in &mut run_output.files {
                if let Some(extra) = by_file.remove(&res.file_id) {
                    for d in extra {
                        let already = res.remaining_diagnostics.iter().any(|existing| {
                            existing.rule_id == d.rule_id
                                && existing.range.start == d.range.start
                                && existing.range.end == d.range.end
                        });
                        if !already {
                            res.remaining_diagnostics.push(d);
                        }
                    }
                }
            }
        }
    }

    // Apply `--profile` and `--confidence` filters across all languages' diagnostics.
    if args.profile != CheckProfile::All || args.confidence != ConfidenceLevel::All {
        for res in &mut run_output.files {
            res.remaining_diagnostics.retain(|d| {
                args.profile.allows_rule(&d.rule_id, &d.rule_name)
                    && args.confidence.allows_diagnostic(d)
            });
        }
    }

    let mut baseline_suppressed: Option<usize> = None;
    let mut baseline_stale: Option<usize> = None;
    let mut updated_baseline_info: Option<(PathBuf, usize, usize)> = None;

    if args.update_baseline {
        if let Some(ref baseline_path) = effective_baseline {
            let snapshot_items: Vec<(&str, &str, &riffty_core::Diagnostic)> = run_output
                .files
                .iter()
                .flat_map(|res| {
                    res.remaining_diagnostics
                        .iter()
                        .map(move |d| (res.relative_path.as_str(), res.final_source.as_str(), d))
                })
                .collect();
            let baseline_file = BaselineFile::from_diagnostics(snapshot_items);
            let json = baseline_file
                .to_json_pretty()
                .map_err(|e| format!("failed to serialize baseline: {e}"))?;
            if let Some(parent) = baseline_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "failed to create baseline directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
            std::fs::write(baseline_path, json).map_err(|e| {
                format!("failed to write baseline {}: {e}", baseline_path.display())
            })?;
            updated_baseline_info = Some((
                baseline_path.clone(),
                baseline_file.entries.len(),
                baseline_file.total_violations(),
            ));
        }
    } else if let Some(ref baseline_path) = effective_baseline {
        let raw = std::fs::read_to_string(baseline_path)
            .map_err(|e| format!("failed to read baseline {}: {e}", baseline_path.display()))?;
        let baseline_file = BaselineFile::from_json_str(&raw)?;

        let mut indexed: Vec<(usize, riffty_core::Diagnostic)> = Vec::new();
        for (file_idx, res) in run_output.files.iter_mut().enumerate() {
            for diag in std::mem::take(&mut res.remaining_diagnostics) {
                indexed.push((file_idx, diag));
            }
        }
        let outcome = baseline_file.filter_new(indexed, |(file_idx, diag)| {
            let res = &run_output.files[*file_idx];
            diagnostic_fingerprint(&res.relative_path, &res.final_source, diag).0
        });
        baseline_suppressed = Some(outcome.suppressed_count);
        baseline_stale = Some(outcome.stale_count);
        for (file_idx, diag) in outcome.new_items {
            run_output.files[file_idx].remaining_diagnostics.push(diag);
        }
    }

    let id_to_file: HashMap<FileId, (&Path, &str)> = workspace_files
        .iter()
        .map(|wf| (wf.file_id, (wf.path.as_path(), wf.source.as_str())))
        .collect();

    let mut all_healed: Vec<AppliedFixRecord> = Vec::new();
    let mut json_diags: Vec<JsonDiagnosticEntry> = Vec::new();
    let mut dry_run_diffs: Vec<String> = Vec::new();
    let mut has_blocking = false;

    for res in &run_output.files {
        if args.fix
            && res.modified
            && let Some(&(abs, orig_source)) = id_to_file.get(&res.file_id)
        {
            if args.dry_run {
                let diff = render_unified_diff(&res.relative_path, orig_source, &res.final_source);
                if !diff.is_empty() {
                    dry_run_diffs.push(diff);
                }
                has_blocking = true;
            } else {
                fs_adapter.write_patched_file(workspace_root_dir, abs, &res.final_source)?;
            }
        }
        all_healed.extend(res.applied_fixes.iter().cloned());

        let line_index = LineIndex::new(&res.final_source);
        for diag in &res.remaining_diagnostics {
            if matches!(diag.severity, Severity::Error | Severity::Warning) {
                has_blocking = true;
            }
            let start = ByteOffset(diag.range.start.0);
            let (line, col) = line_index.line_col(&res.final_source, start);
            let applicability = diag.fix.as_ref().map(|f| format!("{:?}", f.applicability));
            let suggested_action = diag.fix.as_ref().map(|f| f.title.clone());
            let mut type_proof = diag.type_proof.clone();
            let reference_url = type_proof
                .as_ref()
                .and_then(|v| v.get("reference_url"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .or_else(|| commands::reference_url_for_rule(&diag.rule_id).map(str::to_string));
            if let Some(ref url) = reference_url {
                match type_proof {
                    Some(serde_json::Value::Object(ref mut map)) => {
                        map.entry("reference_url".to_string())
                            .or_insert_with(|| serde_json::json!(url));
                    }
                    None => {
                        type_proof = Some(serde_json::json!({ "reference_url": url }));
                    }
                    _ => {}
                }
            }

            json_diags.push(JsonDiagnosticEntry {
                file: res.relative_path.clone(),
                line,
                column: col,
                rule_id: diag.rule_id.clone(),
                rule_name: diag.rule_name.clone(),
                severity: diag.severity.as_upper_str().to_string(),
                confidence: Some(ConfidenceLevel::diagnostic_tier(diag).to_string()),
                message: diag.message.clone(),
                applicability,
                suggested_action,
                reference_url,
                type_proof,
            });
        }
    }

    if args.require_tier2 {
        for prov in &run_output.provenance {
            if prov.tier != AnalysisTier::Tier2Semantic {
                let reason = prov
                    .degraded_reason
                    .as_deref()
                    .unwrap_or("degraded below Tier 2 semantic analysis");
                let hint = prov
                    .remediation_hint
                    .as_deref()
                    .map(|h| format!(" ({h})"))
                    .unwrap_or_default();
                return Err(format!(
                    "--require-tier2 failed for {}: {reason}{hint}",
                    prov.language.as_str()
                ));
            }
        }
    }

    let elapsed = started_at.elapsed();
    let elapsed_ms = elapsed.as_millis() as u64;
    if show_tty_progress {
        let _ = write!(std::io::stderr(), "\r\x1b[2K");
        let _ = std::io::stderr().flush();
    }

    match args.format {
        OutputFormat::Text => {
            for diff in &dry_run_diffs {
                print!("{diff}");
            }
            for d in &json_diags {
                let app_tag = d
                    .applicability
                    .as_deref()
                    .map(|a| format!(" [fix:{a}]"))
                    .unwrap_or_default();
                println!(
                    "{}:{}:{}: {} [{}]{} {}",
                    d.file, d.line, d.column, d.rule_id, d.severity, app_tag, d.message
                );
                if let Some(ref url) = d.reference_url {
                    println!("  ref: {url}");
                }
            }
            if args.summary {
                print_summary(&run_output.provenance, &all_healed, &json_diags);
            }
            let mode_note = if args.fix && args.dry_run {
                " (dry-run, no files written)"
            } else {
                ""
            };
            let baseline_note = match (baseline_suppressed, baseline_stale) {
                (Some(sup), Some(stale)) if sup > 0 && stale > 0 => format!(
                    " ({sup} frozen by baseline; {stale} stale baseline entr{} can be ratcheted with --update-baseline)",
                    if stale == 1 { "y" } else { "ies" }
                ),
                (Some(sup), _) if sup > 0 => format!(" ({sup} frozen by baseline)"),
                (_, Some(stale)) if stale > 0 => format!(
                    " ({stale} stale baseline entr{} can be ratcheted with --update-baseline)",
                    if stale == 1 { "y" } else { "ies" }
                ),
                _ => String::new(),
            };
            println!(
                "riffty: checked {} file(s) in {}, auto-healed {} fix(es){}, {} remaining diagnostic(s){}.",
                run_output.files.len(),
                format_elapsed(elapsed),
                all_healed.len(),
                mode_note,
                json_diags.len(),
                baseline_note
            );
            if let Some((path, entries, total)) = &updated_baseline_info {
                println!(
                    "riffty: updated baseline {} ({} unique entry(ies), {} total violation(s)).",
                    path.display(),
                    entries,
                    total
                );
            }
        }
        OutputFormat::Json => {
            let report = JsonCheckReport {
                files_checked: run_output.files.len(),
                elapsed_ms,
                auto_healed_count: all_healed.len(),
                diagnostics_count: json_diags.len(),
                baseline_suppressed,
                baseline_stale,
                dry_run: args.fix && args.dry_run,
                provenance: run_output.provenance,
                auto_healed: all_healed,
                diagnostics: json_diags,
            };
            let out = serde_json::to_string_pretty(&report)
                .map_err(|e| format!("JSON serialization error: {e}"))?;
            println!("{out}");
        }
        OutputFormat::Sarif => {
            let sarif_doc = sarif::render_sarif_report(&json_diags, &run_output.provenance);
            let out = serde_json::to_string_pretty(&sarif_doc)
                .map_err(|e| format!("SARIF serialization error: {e}"))?;
            println!("{out}");
        }
    }

    if args.update_baseline {
        Ok(false)
    } else {
        Ok(has_blocking)
    }
}

fn print_summary(
    provenance: &[AnalysisProvenance],
    healed: &[AppliedFixRecord],
    diags: &[JsonDiagnosticEntry],
) {
    println!("\nSummary:");
    for p in provenance {
        let tier_label = match p.tier {
            AnalysisTier::Tier2Semantic => "tier2_semantic",
            AnalysisTier::Tier1Syntactic => "tier1_syntactic",
        };
        let detail = p.runtime_detail.as_deref().unwrap_or("default");
        println!(
            "  - {:<6} | {:<15} | {} file(s) | {}",
            p.language.as_str(),
            tier_label,
            p.files_analyzed,
            detail
        );
        if let Some(ref reason) = p.degraded_reason {
            println!("    degraded: {reason}");
        }
    }
    let mut by_rule: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for d in diags {
        *by_rule.entry(d.rule_id.as_str()).or_insert(0) += 1;
    }
    if !by_rule.is_empty() {
        println!("  Remaining diagnostics by rule:");
        for (rule, count) in by_rule {
            println!("    {rule}: {count}");
        }
    }
    if !healed.is_empty() {
        println!("  Auto-healed fixes: {}", healed.len());
    }
}

fn format_elapsed(d: Duration) -> String {
    let ms = d.as_millis();
    if ms < 1_000 {
        format!("{ms}ms")
    } else {
        format!("{:.2}s", d.as_secs_f64())
    }
}

fn normalize_rel(p: &str) -> String {
    p.replace('\\', "/").trim_start_matches("./").to_string()
}

#[derive(Serialize)]
struct TestMetricsOutput {
    files_scanned: usize,
    assertions: usize,
    skips: usize,
}

fn is_test_file_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_test_filename(name) {
        return true;
    }
    let in_dunder_tests = path
        .parent()
        .is_some_and(|p| p.components().any(|c| c.as_os_str() == "__tests__"));
    if in_dunder_tests {
        return matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("ts" | "tsx" | "mts" | "cts" | "js" | "jsx" | "mjs" | "cjs")
        );
    }
    let in_rust_tests = path
        .parent()
        .is_some_and(|p| p.components().any(|c| c.as_os_str() == "tests"));
    if in_rust_tests && path.extension().and_then(|e| e.to_str()) == Some("rs") {
        return true;
    }
    false
}

fn is_test_filename(name: &str) -> bool {
    (name.starts_with("test_") && name.ends_with(".py"))
        || name.ends_with("_test.py")
        || name.ends_with("Test.java")
        || name.ends_with("Tests.java")
        || name.ends_with("IT.java")
        || name.ends_with(".spec.ts")
        || name.ends_with(".test.ts")
        || name.ends_with(".spec.tsx")
        || name.ends_with(".test.tsx")
        || name.ends_with(".spec.mts")
        || name.ends_with(".test.mts")
        || name.ends_with(".spec.cts")
        || name.ends_with(".test.cts")
        || name.ends_with(".spec.js")
        || name.ends_with(".test.js")
        || name.ends_with(".spec.jsx")
        || name.ends_with(".test.jsx")
        || name.ends_with(".spec.mjs")
        || name.ends_with(".test.mjs")
        || name.ends_with(".spec.cjs")
        || name.ends_with(".test.cjs")
        || name.ends_with("_test.rs")
        || name.ends_with("_tests.rs")
}

fn run_test_metrics_ast(roots: &[PathBuf]) -> Result<bool, String> {
    let mut files_scanned = 0usize;
    let mut assertions = 0usize;
    let mut skips = 0usize;

    fn is_ignored_dir(name: &str) -> bool {
        matches!(
            name,
            ".git"
                | "node_modules"
                | "target"
                | ".venv"
                | ".riffter"
                | ".riffty"
                | "dist"
                | "build"
        )
    }

    fn visit(
        dir: &Path,
        depth: usize,
        files_scanned: &mut usize,
        assertions: &mut usize,
        skips: &mut usize,
    ) {
        if depth > 16 {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str())
                    && !is_ignored_dir(name)
                {
                    visit(&path, depth + 1, files_scanned, assertions, skips);
                }
            } else if ft.is_file()
                && is_test_file_path(&path)
                && let Ok(src) = std::fs::read_to_string(&path)
            {
                let counts = count_test_integrity_ast(&path, &src);
                *files_scanned += 1;
                *assertions += counts.assertions;
                *skips += counts.skips;
            }
        }
    }

    for root in roots {
        if root.is_file() {
            let src = std::fs::read_to_string(root)
                .map_err(|e| format!("failed reading {}: {e}", root.display()))?;
            let counts = count_test_integrity_ast(root, &src);
            files_scanned += 1;
            assertions += counts.assertions;
            skips += counts.skips;
        } else if root.is_dir() {
            visit(root, 0, &mut files_scanned, &mut assertions, &mut skips);
        } else {
            return Err(format!("path does not exist: {}", root.display()));
        }
    }

    let out = TestMetricsOutput {
        files_scanned,
        assertions,
        skips,
    };
    let json = serde_json::to_string(&out).map_err(|e| e.to_string())?;
    println!("{json}");
    Ok(false)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ApproveError {
    NonTty(String),
    Reject(String),
}

impl ApproveError {
    fn exit_code(&self) -> u8 {
        match self {
            Self::NonTty(_) => 2,
            Self::Reject(_) => dispatcher::EXIT_REJECT,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::NonTty(msg) | Self::Reject(msg) => msg,
        }
    }
}

#[derive(Debug, Serialize)]
struct ApprovalProofRecord {
    run_id: String,
    approved_by: String,
    approved_at_utc: String,
    state_sha256: String,
    tty_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    strict_mode: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seal_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seal_sig_sha256: Option<String>,
}

fn is_safe_run_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn resolve_approval_principal(explicit: Option<&str>) -> String {
    if let Some(p) = explicit {
        return p.to_string();
    }
    std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| "unknown".to_string())
}

fn resolve_trusted_keys_dir() -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("RIFFTY_TRUSTED_KEYS_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .map(|home| PathBuf::from(home).join(".riffty").join("trusted_keys"))
}

fn is_valid_principal_username(username: &str) -> bool {
    !username.is_empty()
        && username
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

fn validate_human_principal(principal: &str) -> Result<String, ApproveError> {
    let trimmed = principal.trim();
    if trimmed.is_empty() {
        return Err(ApproveError::Reject(
            "REJECT: Approval principal (`approved_by` / `$USER`) must be non-empty.".to_string(),
        ));
    }
    if let Some((namespace, username)) = trimmed.split_once(':') {
        if !namespace.eq_ignore_ascii_case("user") {
            return Err(ApproveError::Reject(format!(
                "REJECT: Principal `{trimmed}` uses disallowed namespace `{namespace}:` — only human `user:` principals (or bare human usernames) are permitted; `agent:`/`system:`/`workload:` self-approval is strictly forbidden."
            )));
        }
        if !is_valid_principal_username(username) {
            return Err(ApproveError::Reject(format!(
                "REJECT: Principal `{trimmed}` has invalid username `{username}` (must match `[A-Za-z0-9._@-]+`)."
            )));
        }
        return Ok(format!("user:{username}"));
    }
    if !is_valid_principal_username(trimmed) {
        return Err(ApproveError::Reject(format!(
            "REJECT: Principal `{trimmed}` contains invalid characters (must match `[A-Za-z0-9._@-]+`)."
        )));
    }
    Ok(trimmed.to_string())
}

fn build_approve_resume_forward_args(ws_root: &Path, id: &str, strict: bool) -> Vec<String> {
    let mut forward_args = vec![
        "--repo".to_string(),
        ws_root.display().to_string(),
        "--resume".to_string(),
        id.to_string(),
    ];
    if strict {
        forward_args.push("--strict".to_string());
    }
    forward_args
}

fn verify_strict_ed25519_seal(
    real_ws: &Path,
    trusted_keys_dir: Option<&Path>,
) -> Result<(String, String), ApproveError> {
    let seal_json_path = real_ws.join(".riffty").join("seal").join("spec.seal.json");
    let seal_sig_path = real_ws.join(".riffty").join("seal").join("spec.seal.sig");

    let real_seal_json = seal_json_path.canonicalize().map_err(|_| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` requires Ed25519 seal manifest `{}`.",
            seal_json_path.display()
        ))
    })?;
    let real_seal_sig = seal_sig_path.canonicalize().map_err(|_| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` requires Ed25519 seal signature `{}`.",
            seal_sig_path.display()
        ))
    })?;

    if !real_seal_json.starts_with(real_ws) || !real_seal_sig.starts_with(real_ws) {
        return Err(ApproveError::Reject(
            "REJECT: `--strict` seal file escapes workspace via symlink.".to_string(),
        ));
    }
    if !real_seal_json.is_file() || !real_seal_sig.is_file() {
        return Err(ApproveError::Reject(
            "REJECT: `--strict` requires regular files `.riffty/seal/spec.seal.json` and `.riffty/seal/spec.seal.sig`.".to_string(),
        ));
    }

    let seal_json_bytes = std::fs::read(&real_seal_json).map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` failed reading `{}`: {e}",
            real_seal_json.display()
        ))
    })?;
    if seal_json_bytes.is_empty() {
        return Err(ApproveError::Reject(
            "REJECT: `--strict` seal manifest `.riffty/seal/spec.seal.json` is empty.".to_string(),
        ));
    }
    let parsed_seal: serde_json::Value = serde_json::from_slice(&seal_json_bytes).map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` seal manifest `.riffty/seal/spec.seal.json` is malformed JSON: {e}"
        ))
    })?;
    if !parsed_seal.is_object() {
        return Err(ApproveError::Reject(
            "REJECT: `--strict` seal manifest `.riffty/seal/spec.seal.json` must be a JSON object."
                .to_string(),
        ));
    }

    let seal_sig_bytes = std::fs::read(&real_seal_sig).map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` failed reading `{}`: {e}",
            real_seal_sig.display()
        ))
    })?;
    let sig_str = std::str::from_utf8(&seal_sig_bytes)
        .map_err(|_| {
            ApproveError::Reject(
                "REJECT: `--strict` seal signature `.riffty/seal/spec.seal.sig` must be valid UTF-8."
                    .to_string(),
            )
        })?
        .trim();
    if sig_str.is_empty() {
        return Err(ApproveError::Reject(
            "REJECT: `--strict` seal signature `.riffty/seal/spec.seal.sig` is empty.".to_string(),
        ));
    }

    let keys_dir = trusted_keys_dir.ok_or_else(|| {
        ApproveError::Reject(
            "REJECT: `--strict` requires an out-of-repo Ed25519 trust store (`RIFFTY_TRUSTED_KEYS_DIR` or `~/.riffty/trusted_keys`)."
                .to_string(),
        )
    })?;
    let real_keys_dir = keys_dir.canonicalize().map_err(|_| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` out-of-repo Ed25519 trust store `{}` is missing.",
            keys_dir.display()
        ))
    })?;
    if !real_keys_dir.is_dir() {
        return Err(ApproveError::Reject(format!(
            "REJECT: `--strict` out-of-repo Ed25519 trust store `{}` is not a directory.",
            real_keys_dir.display()
        )));
    }
    if real_keys_dir.starts_with(real_ws) {
        return Err(ApproveError::Reject(format!(
            "REJECT: `--strict` Ed25519 trust store `{}` resides inside workspace `{}` — refusing in-repo public key trust root.",
            real_keys_dir.display(),
            real_ws.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&real_keys_dir)
            .map_err(|e| {
                ApproveError::Reject(format!(
                    "REJECT: Cannot stat Ed25519 trust store `{}`: {e}",
                    real_keys_dir.display()
                ))
            })?
            .permissions()
            .mode();
        if (dir_mode & 0o002) != 0 && (dir_mode & 0o1000) == 0 {
            return Err(ApproveError::Reject(format!(
                "REJECT: `--strict` Ed25519 trust store `{}` is world-writable without sticky bit.",
                real_keys_dir.display()
            )));
        }
    }

    let entries = std::fs::read_dir(&real_keys_dir).map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: `--strict` cannot read Ed25519 trust store `{}`: {e}",
            real_keys_dir.display()
        ))
    })?;
    let mut found_trusted_pub = false;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pub") {
            continue;
        }
        let Ok(real_pub) = path.canonicalize() else {
            continue;
        };
        if real_pub.starts_with(real_ws) || !real_pub.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&real_pub)
                && (meta.permissions().mode() & 0o002) != 0
            {
                continue;
            }
        }
        if std::fs::read(&real_pub).is_ok_and(|b| !b.is_empty()) {
            found_trusted_pub = true;
            break;
        }
    }
    if !found_trusted_pub {
        return Err(ApproveError::Reject(format!(
            "REJECT: `--strict` requires at least one non-empty out-of-repo `.pub` Ed25519 key in `{}`.",
            real_keys_dir.display()
        )));
    }

    Ok((
        liturgy_report::sha256_hex_bytes(&seal_json_bytes),
        liturgy_report::sha256_hex_bytes(&seal_sig_bytes),
    ))
}

#[cfg(test)]
fn validate_and_persist_approval(
    ws_root: &Path,
    id: &str,
    tty_verified: bool,
) -> Result<PathBuf, ApproveError> {
    let principal = resolve_approval_principal(None);
    validate_and_persist_approval_strict(ws_root, id, tty_verified, &principal, false, None)
}

fn validate_and_persist_approval_strict(
    ws_root: &Path,
    id: &str,
    tty_verified: bool,
    principal: &str,
    strict: bool,
    trusted_keys_dir: Option<&Path>,
) -> Result<PathBuf, ApproveError> {
    let approved_by = validate_human_principal(principal)?;
    if !tty_verified {
        return Err(ApproveError::NonTty(format!(
            "REJECT: `riffty approve {id}` requires an interactive human TTY; non-TTY/agent self-approval is blocked."
        )));
    }
    if !is_safe_run_id(id) {
        return Err(ApproveError::Reject(format!(
            "REJECT: Invalid approval ID `{id}` (must contain only ASCII letters, digits, `-`, `_`, or `.`, without `..`)."
        )));
    }

    let real_ws = ws_root.canonicalize().map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: Cannot canonicalize workspace root `{}`: {e}",
            ws_root.display()
        ))
    })?;

    let strict_hashes = if strict {
        Some(verify_strict_ed25519_seal(&real_ws, trusted_keys_dir)?)
    } else {
        None
    };

    let primary_state = ws_root.join(".riffty/state/state.json");
    let legacy_state = ws_root.join(".riffter/state.json");
    let state_path = if std::fs::symlink_metadata(&primary_state).is_ok() {
        primary_state
    } else {
        legacy_state
    };

    let real_state = state_path.canonicalize().map_err(|_| {
        ApproveError::Reject(format!(
            "REJECT: No pending pipeline state found at `{}` for approval ID `{id}`.",
            state_path.display()
        ))
    })?;
    if !real_state.starts_with(&real_ws) {
        return Err(ApproveError::Reject(format!(
            "REJECT: Pipeline state `{}` resolves to `{}` outside workspace `{}` (symlink escape blocked).",
            state_path.display(),
            real_state.display(),
            real_ws.display()
        )));
    }

    let raw_bytes = std::fs::read(&real_state).map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: Failed reading pipeline state `{}`: {e}",
            real_state.display()
        ))
    })?;
    let state_sha256 = liturgy_report::sha256_hex_bytes(&raw_bytes);
    let state_json: serde_json::Value = serde_json::from_slice(&raw_bytes)
        .map_err(|e| ApproveError::Reject(format!("REJECT: Corrupt pipeline state JSON: {e}")))?;

    let run_id = state_json
        .get("runId")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let last_status = state_json
        .get("lastStatus")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if run_id != id || last_status != "AWAITING_HUMAN_SEAL" {
        return Err(ApproveError::Reject(format!(
            "REJECT: Approval ID `{id}` does not match a pending AWAITING_HUMAN_SEAL run (found runId=`{run_id}`, status=`{last_status}`)."
        )));
    }

    let approvals_dir = real_ws.join(".riffty").join("state").join("approvals");
    let resolved_approvals_dir =
        dispatcher::resolve_path_via_nearest_existing_ancestor(&approvals_dir).map_err(|e| {
            ApproveError::Reject(format!(
                "REJECT: Cannot verify approvals directory containment: {e}"
            ))
        })?;
    if !resolved_approvals_dir.starts_with(&real_ws) {
        return Err(ApproveError::Reject(format!(
            "REJECT: Approvals directory `{}` escapes workspace `{}` via symlink.",
            approvals_dir.display(),
            real_ws.display()
        )));
    }
    std::fs::create_dir_all(&approvals_dir).map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: Failed creating approvals directory `{}`: {e}",
            approvals_dir.display()
        ))
    })?;
    let real_approvals_dir = approvals_dir.canonicalize().map_err(|e| {
        ApproveError::Reject(format!(
            "REJECT: Cannot canonicalize approvals directory `{}`: {e}",
            approvals_dir.display()
        ))
    })?;
    if !real_approvals_dir.starts_with(&real_ws) {
        return Err(ApproveError::Reject(format!(
            "REJECT: Approvals directory `{}` escaped workspace `{}`.",
            real_approvals_dir.display(),
            real_ws.display()
        )));
    }

    let approval_path = real_approvals_dir.join(format!("{run_id}.json"));
    if let Ok(meta) = std::fs::symlink_metadata(&approval_path)
        && meta.file_type().is_symlink()
    {
        return Err(ApproveError::Reject(format!(
            "REJECT: Refusing to overwrite symlinked approval proof `{}`.",
            approval_path.display()
        )));
    }

    let (strict_mode, seal_sha256, seal_sig_sha256) = match strict_hashes {
        Some((s_sha, sig_sha)) => (Some(true), Some(s_sha), Some(sig_sha)),
        None => (None, None, None),
    };
    let record = ApprovalProofRecord {
        run_id: run_id.to_string(),
        approved_by,
        approved_at_utc: liturgy_report::format_utc_now(),
        state_sha256,
        tty_verified: true,
        strict_mode,
        seal_sha256,
        seal_sig_sha256,
    };
    let mut payload = serde_json::to_string_pretty(&record).map_err(|e| {
        ApproveError::Reject(format!("REJECT: Failed serializing approval proof: {e}"))
    })?;
    payload.push('\n');

    let tmp_name = format!(
        ".{run_id}.tmp.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = real_approvals_dir.join(tmp_name);
    {
        let mut open_opts = std::fs::OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        let mut f = open_opts.open(&tmp_path).map_err(|e| {
            ApproveError::Reject(format!(
                "REJECT: Failed creating temporary approval proof `{}`: {e}",
                tmp_path.display()
            ))
        })?;
        f.write_all(payload.as_bytes()).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            ApproveError::Reject(format!(
                "REJECT: Failed writing temporary approval proof: {e}"
            ))
        })?;
        f.sync_all().map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            ApproveError::Reject(format!(
                "REJECT: Failed syncing temporary approval proof: {e}"
            ))
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp_path, &approval_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_path);
        ApproveError::Reject(format!(
            "REJECT: Failed atomically persisting approval proof `{}`: {e}",
            approval_path.display()
        ))
    })?;

    Ok(approval_path)
}

fn build_solve_forward_args(args: &SolveArgs) -> Vec<String> {
    let mut forward = args.args.clone();
    let dd_pos = forward.iter().position(|a| a == "--");
    let pre_dd = match dd_pos {
        Some(idx) => &forward[..idx],
        None => &forward[..],
    };

    let mut to_insert = Vec::new();
    if let Some(ref key_env) = args.api_key_env {
        let already_has_api_key_env = pre_dd
            .iter()
            .any(|a| a == "--api-key-env" || a.starts_with("--api-key-env="));
        if !already_has_api_key_env {
            to_insert.push("--api-key-env".to_string());
            to_insert.push(key_env.clone());
        }
    }
    if args.workspace != Path::new(".") {
        let already_has_repo = pre_dd
            .iter()
            .any(|a| a == "--repo" || a == "-r" || a.starts_with("--repo="));
        if !already_has_repo {
            to_insert.push("--repo".to_string());
            to_insert.push(args.workspace.display().to_string());
        }
    }

    if !to_insert.is_empty() {
        if let Some(idx) = dd_pos {
            forward.splice(idx..idx, to_insert);
        } else {
            forward.extend(to_insert);
        }
    }
    forward
}

const ALLOWED_BOARD_SCOPES: &[&str] = &[
    "architecture",
    "implementation",
    "release",
    "product-strategy",
];

fn validate_review_scope(layer: &str, scope: &str) -> Result<String, String> {
    let trimmed = scope.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "riffty review {layer} error: `--scope` must be non-empty"
        ));
    }
    if layer == "board" && !ALLOWED_BOARD_SCOPES.contains(&trimmed) {
        return Err(format!(
            "riffty review board error: invalid `--scope` `{trimmed}` (allowed: {})",
            ALLOWED_BOARD_SCOPES.join(", ")
        ));
    }
    Ok(trimmed.to_string())
}

fn collect_yaml_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read rules directory `{}`: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry
            .map_err(|e| format!("failed to read directory entry in `{}`: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_yaml_files_recursive(&path, out)?;
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
        {
            out.push(path);
        }
    }
    Ok(())
}

/// Expands `--rules` inputs (individual YAML/SQLite files and/or directories) into an ordered,
/// deduplicated list of rule files. Each directory is recursively walked for `.yml` / `.yaml` files
/// and sorted in deterministic lexicographical order.
fn expand_rule_inputs(inputs: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut expanded: Vec<PathBuf> = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();

    for input in inputs {
        if input.is_dir() {
            let mut dir_files = Vec::new();
            collect_yaml_files_recursive(input, &mut dir_files)?;
            dir_files.sort();
            for file in dir_files {
                let key = file.canonicalize().unwrap_or_else(|_| file.clone());
                if seen.insert(key) {
                    expanded.push(file);
                }
            }
        } else if input.is_file() {
            let key = input.canonicalize().unwrap_or_else(|_| input.clone());
            if seen.insert(key) {
                expanded.push(input.clone());
            }
        } else {
            return Err(format!("rules path does not exist: `{}`", input.display()));
        }
    }

    Ok(expanded)
}

#[allow(clippy::too_many_arguments)]
fn load_rules_from_inputs(
    inputs: &[PathBuf],
    workspace_root_dir: &Path,
    py_rules: &mut Vec<Box<dyn RulePlugin>>,
    jsts_rules: &mut Vec<RefasterYamlRule>,
    java_yaml_rules: &mut Vec<RefasterYamlRule>,
    rust_yaml_rules: &mut Vec<RefasterYamlRule>,
    go_yaml_rules: &mut Vec<RefasterYamlRule>,
    csharp_yaml_rules: &mut Vec<RefasterYamlRule>,
    zig_yaml_rules: &mut Vec<RefasterYamlRule>,
    cpp_yaml_rules: &mut Vec<RefasterYamlRule>,
    loaded_paths: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let expanded = expand_rule_inputs(inputs)?;
    let mut seen: std::collections::HashSet<PathBuf> = loaded_paths
        .iter()
        .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
        .collect();

    for rules_path in expanded {
        let key = rules_path
            .canonicalize()
            .unwrap_or_else(|_| rules_path.clone());
        if !seen.insert(key) {
            continue;
        }
        let is_sqlite = matches!(
            rules_path.extension().and_then(|e| e.to_str()),
            Some("db" | "sqlite" | "sqlite3")
        );
        if is_sqlite {
            let (py_db, jsts_db, java_db, query) =
                load_rules_from_sqlite_for_workspace(&rules_path, workspace_root_dir)?;
            py_rules.extend(py_db);
            jsts_rules.extend(jsts_db);
            java_yaml_rules.extend(java_db);
            rust_yaml_rules.extend(riffty_adapter_refaster::rust_rules_from_query(&query));
            go_yaml_rules.extend(riffty_adapter_refaster::go_rules_from_query(&query));
            csharp_yaml_rules.extend(riffty_adapter_refaster::csharp_rules_from_query(&query));
            zig_yaml_rules.extend(riffty_adapter_refaster::zig_rules_from_query(&query));
            cpp_yaml_rules.extend(riffty_adapter_refaster::cpp_rules_from_query(&query));
            loaded_paths.push(rules_path);
        } else {
            let yaml_rules =
                RefasterYamlRule::from_yaml_file_for_language(&rules_path, Language::Python)?;
            py_rules.extend(yaml_rules);
            jsts_rules.extend(RefasterYamlRule::jsts_rules_from_file(&rules_path)?);
            java_yaml_rules.extend(RefasterYamlRule::java_rules_from_file(&rules_path)?);
            rust_yaml_rules.extend(RefasterYamlRule::rust_rules_from_file(&rules_path)?);
            go_yaml_rules.extend(RefasterYamlRule::go_rules_from_file(&rules_path)?);
            csharp_yaml_rules.extend(RefasterYamlRule::csharp_rules_from_file(&rules_path)?);
            zig_yaml_rules.extend(RefasterYamlRule::zig_rules_from_file(&rules_path)?);
            cpp_yaml_rules.extend(RefasterYamlRule::cpp_rules_from_file(&rules_path)?);
            loaded_paths.push(rules_path);
        }
    }

    // Auto-discover local `.riffty/rules/*.yml` workspace rules
    for local_rule_file in discover_local_workspace_rule_files(workspace_root_dir) {
        let key = local_rule_file
            .canonicalize()
            .unwrap_or_else(|_| local_rule_file.clone());
        if seen.insert(key) {
            py_rules.extend(RefasterYamlRule::from_yaml_file_for_language(
                &local_rule_file,
                Language::Python,
            )?);
            jsts_rules.extend(RefasterYamlRule::jsts_rules_from_file(&local_rule_file)?);
            java_yaml_rules.extend(RefasterYamlRule::java_rules_from_file(&local_rule_file)?);
            rust_yaml_rules.extend(RefasterYamlRule::rust_rules_from_file(&local_rule_file)?);
            go_yaml_rules.extend(RefasterYamlRule::go_rules_from_file(&local_rule_file)?);
            csharp_yaml_rules.extend(RefasterYamlRule::csharp_rules_from_file(&local_rule_file)?);
            zig_yaml_rules.extend(RefasterYamlRule::zig_rules_from_file(&local_rule_file)?);
            cpp_yaml_rules.extend(RefasterYamlRule::cpp_rules_from_file(&local_rule_file)?);
            loaded_paths.push(local_rule_file);
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_review_forward_args(
    layer: &str,
    ws_root: &Path,
    scope: &str,
    format: Option<ReviewFormat>,
    out_dir: Option<&Path>,
    diff: bool,
    base: Option<&str>,
    max_files: Option<usize>,
    extra_args: &[String],
) -> Result<Vec<String>, String> {
    let valid_scope = validate_review_scope(layer, scope)?;
    let mut forward = vec![
        layer.to_string(),
        "--workspace".to_string(),
        ws_root.display().to_string(),
        "--scope".to_string(),
        valid_scope,
    ];
    if let Some(fmt) = format {
        forward.push("--format".to_string());
        forward.push(fmt.as_str().to_string());
    }
    if let Some(dir) = out_dir {
        forward.push("--out-dir".to_string());
        forward.push(dir.display().to_string());
    }
    if diff {
        forward.push("--diff".to_string());
    }
    if let Some(base_ref) = base {
        forward.push("--base".to_string());
        forward.push(base_ref.to_string());
    }
    if let Some(max_f) = max_files {
        forward.push("--max-files".to_string());
        forward.push(max_f.to_string());
    }
    forward.extend(extra_args.iter().cloned());
    Ok(forward)
}

#[cfg(test)]
mod approve_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "riffty-approve-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn approve_persists_structured_proof_atomically_when_contained_and_tty_verified() {
        let ws = make_temp_dir("valid");
        let state_dir = ws.join(".riffty/state");
        std::fs::create_dir_all(&state_dir).unwrap();
        let state_payload = r#"{"runId":"run-stage2-001","lastStatus":"AWAITING_HUMAN_SEAL"}"#;
        std::fs::write(state_dir.join("state.json"), state_payload).unwrap();

        let proof_path = validate_and_persist_approval(&ws, "run-stage2-001", true)
            .expect("valid approval should persist proof");
        assert!(proof_path.is_file());
        assert_eq!(
            proof_path.file_name().and_then(|n| n.to_str()),
            Some("run-stage2-001.json")
        );

        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&proof_path).unwrap()).unwrap();
        assert_eq!(parsed["run_id"], "run-stage2-001");
        assert_eq!(parsed["tty_verified"], true);
        assert_eq!(
            parsed["state_sha256"],
            liturgy_report::sha256_hex_bytes(state_payload.as_bytes())
        );
        assert!(
            parsed["approved_by"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(
            parsed["approved_at_utc"]
                .as_str()
                .is_some_and(|s| s.ends_with('Z'))
        );

        // Non-TTY must be rejected with exit code 2
        let non_tty_err = validate_and_persist_approval(&ws, "run-stage2-001", false).unwrap_err();
        assert_eq!(non_tty_err.exit_code(), 2);

        // Path traversal run ID must be rejected with exit code 3
        let trav_err = validate_and_persist_approval(&ws, "../escape", true).unwrap_err();
        assert_eq!(trav_err.exit_code(), dispatcher::EXIT_REJECT);

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn approve_rejects_agent_principal_even_when_tty_verified() {
        let ws = make_temp_dir("agent_principal");
        let state_dir = ws.join(".riffty/state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            state_dir.join("state.json"),
            r#"{"runId":"run-stage3-agent","lastStatus":"AWAITING_HUMAN_SEAL"}"#,
        )
        .unwrap();

        for spoofed in [
            "agent:bot",
            "Agent:claude",
            "AGENT:orchestrator",
            "system:riffty",
            "SYSTEM:root",
            "workload:k8s-runner",
            "foo:bar",
            ":alice",
            "user:",
            "user:agent:bot",
            "alice bob",
            "../evil",
        ] {
            let err = validate_and_persist_approval_strict(
                &ws,
                "run-stage3-agent",
                true,
                spoofed,
                false,
                None,
            )
            .unwrap_err();
            assert_eq!(
                err.exit_code(),
                dispatcher::EXIT_REJECT,
                "principal `{spoofed}` must fail closed with exit 3"
            );
        }
        assert!(
            !ws.join(".riffty/state/approvals/run-stage3-agent.json")
                .exists(),
            "must not persist approval proof for disallowed principal"
        );

        // Valid `user:` namespace (case-insensitive) and valid bare username succeed
        assert_eq!(
            validate_human_principal("user:alice.smith-1_2@corp.com").unwrap(),
            "user:alice.smith-1_2@corp.com"
        );
        assert_eq!(validate_human_principal("USER:bob").unwrap(), "user:bob");
        assert_eq!(validate_human_principal("alice").unwrap(), "alice");

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn approve_forwards_resume_id_and_strict_flag_to_orchestrator() {
        let ws = PathBuf::from("/tmp/example-repo");
        assert_eq!(
            build_approve_resume_forward_args(&ws, "run-42", false),
            vec!["--repo", "/tmp/example-repo", "--resume", "run-42"]
        );
        assert_eq!(
            build_approve_resume_forward_args(&ws, "run-42", true),
            vec![
                "--repo",
                "/tmp/example-repo",
                "--resume",
                "run-42",
                "--strict"
            ]
        );
    }

    #[test]
    fn approve_strict_enforces_ed25519_seal_files_and_out_of_repo_trust_store() {
        let ws = make_temp_dir("strict_ws");
        let outside_keys = make_temp_dir("strict_keys");
        let state_dir = ws.join(".riffty/state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(
            state_dir.join("state.json"),
            r#"{"runId":"run-stage3-strict","lastStatus":"AWAITING_HUMAN_SEAL"}"#,
        )
        .unwrap();

        // 1. Missing seal files -> fail closed with exit 3
        let err_missing = validate_and_persist_approval_strict(
            &ws,
            "run-stage3-strict",
            true,
            "alice",
            true,
            Some(&outside_keys),
        )
        .unwrap_err();
        assert_eq!(err_missing.exit_code(), dispatcher::EXIT_REJECT);

        // 2. Present seal files, but missing .pub key in out-of-repo trust store -> fail closed with exit 3
        let seal_dir = ws.join(".riffty/seal");
        std::fs::create_dir_all(&seal_dir).unwrap();
        std::fs::write(
            seal_dir.join("spec.seal.json"),
            r#"{"specFile":"docs/eventstorming.yml","specSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )
        .unwrap();
        std::fs::write(seal_dir.join("spec.seal.sig"), "c2lnbmF0dXJlLWJ5dGVz").unwrap();

        let err_no_key = validate_and_persist_approval_strict(
            &ws,
            "run-stage3-strict",
            true,
            "alice",
            true,
            Some(&outside_keys),
        )
        .unwrap_err();
        assert_eq!(err_no_key.exit_code(), dispatcher::EXIT_REJECT);

        // 3. Trust store placed INSIDE repo -> fail closed with exit 3
        let in_repo_keys = ws.join(".riffty/trusted_keys");
        std::fs::create_dir_all(&in_repo_keys).unwrap();
        std::fs::write(in_repo_keys.join("human.pub"), "FAKE-ED25519-PUBKEY").unwrap();
        let err_in_repo = validate_and_persist_approval_strict(
            &ws,
            "run-stage3-strict",
            true,
            "alice",
            true,
            Some(&in_repo_keys),
        )
        .unwrap_err();
        assert_eq!(err_in_repo.exit_code(), dispatcher::EXIT_REJECT);
        assert!(err_in_repo.message().contains("inside workspace"));

        // 4. Valid seal pair + valid out-of-repo .pub key -> succeeds with 0600 proof
        std::fs::write(outside_keys.join("human.pub"), "MCowBQYDK2VwAyEAexample").unwrap();
        let proof_path = validate_and_persist_approval_strict(
            &ws,
            "run-stage3-strict",
            true,
            "alice",
            true,
            Some(&outside_keys),
        )
        .expect("strict approval with valid seal + out-of-repo trust store should succeed");
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&proof_path).unwrap()).unwrap();
        assert_eq!(parsed["strict_mode"], true);
        assert_eq!(parsed["approved_by"], "alice");
        assert!(
            parsed["seal_sha256"]
                .as_str()
                .is_some_and(|s| s.len() == 64)
        );
        assert!(
            parsed["seal_sig_sha256"]
                .as_str()
                .is_some_and(|s| s.len() == 64)
        );

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&outside_keys);
    }

    #[cfg(unix)]
    #[test]
    fn approve_rejects_state_json_symlink_escape_outside_workspace() {
        use std::os::unix::fs::symlink;

        let ws = make_temp_dir("symlink_ws");
        let outside = make_temp_dir("symlink_outside");
        let outside_state = outside.join("forged_state.json");
        std::fs::write(
            &outside_state,
            r#"{"runId":"run-evil-001","lastStatus":"AWAITING_HUMAN_SEAL"}"#,
        )
        .unwrap();

        let state_dir = ws.join(".riffty/state");
        std::fs::create_dir_all(&state_dir).unwrap();
        symlink(&outside_state, state_dir.join("state.json")).unwrap();

        let err = validate_and_persist_approval(&ws, "run-evil-001", true).unwrap_err();
        assert!(
            err.message().contains("symlink escape blocked"),
            "expected symlink escape rejection, got: {}",
            err.message()
        );
        assert!(
            !ws.join(".riffty/state/approvals/run-evil-001.json")
                .exists(),
            "must not write approval proof when state.json escapes workspace"
        );

        let _ = std::fs::remove_dir_all(&ws);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn solve_forwards_api_key_env_and_explicit_workspace_as_repo() {
        let args = SolveArgs {
            api_key_env: Some("GEMINI_API_KEY".to_string()),
            workspace: PathBuf::from("/tmp/target-repo"),
            args: vec!["--goal".to_string(), "fix bug".to_string()],
        };
        let forwarded = build_solve_forward_args(&args);
        assert_eq!(
            forwarded,
            vec![
                "--goal",
                "fix bug",
                "--api-key-env",
                "GEMINI_API_KEY",
                "--repo",
                "/tmp/target-repo",
            ]
        );

        // When workspace is default `.` and `--repo` is already passed, do not duplicate
        let default_ws_args = SolveArgs {
            api_key_env: Some("OPENAI_API_KEY".to_string()),
            workspace: PathBuf::from("."),
            args: vec!["--repo".to_string(), "/tmp/other".to_string()],
        };
        let forwarded_default = build_solve_forward_args(&default_ws_args);
        assert_eq!(
            forwarded_default,
            vec!["--repo", "/tmp/other", "--api-key-env", "OPENAI_API_KEY"]
        );

        // Flags MUST be inserted BEFORE `--` separator if present
        let dd_args = SolveArgs {
            api_key_env: Some("GEMINI_API_KEY".to_string()),
            workspace: PathBuf::from("/tmp/target-repo"),
            args: vec![
                "--goal".to_string(),
                "fix bug".to_string(),
                "--".to_string(),
                "--repo".to_string(),
                "positional-arg".to_string(),
            ],
        };
        let forwarded_dd = build_solve_forward_args(&dd_args);
        assert_eq!(
            forwarded_dd,
            vec![
                "--goal",
                "fix bug",
                "--api-key-env",
                "GEMINI_API_KEY",
                "--repo",
                "/tmp/target-repo",
                "--",
                "--repo",
                "positional-arg",
            ]
        );
    }

    #[test]
    fn root_cli_exposes_strictly_seven_primary_task_verbs_and_hides_replay() {
        use clap::CommandFactory;
        let cmd = Cli::command();
        let visible: Vec<&str> = cmd
            .get_subcommands()
            .filter(|sc| !sc.is_hide_set() && sc.get_name() != "help")
            .map(|sc| sc.get_name())
            .collect();
        assert_eq!(
            visible,
            vec![
                "check", "solve", "approve", "resume", "status", "doctor", "mcp"
            ]
        );
        let replay_sc = cmd
            .get_subcommands()
            .find(|sc| sc.get_name() == "replay")
            .expect("hidden replay subcommand must be registered");
        assert!(
            replay_sc.is_hide_set(),
            "replay must stay hidden from root --help"
        );
        let review_sc = cmd
            .get_subcommands()
            .find(|sc| sc.get_name() == "review")
            .expect("hidden review subcommand must be registered");
        assert!(
            review_sc.is_hide_set(),
            "review must stay hidden from root --help"
        );
    }

    #[test]
    fn review_board_validates_scope_fail_closed_and_builds_forward_args() {
        let ws = PathBuf::from("/tmp/example-ws");
        let out = PathBuf::from("/tmp/review-out");

        // All 4 allowed board scopes succeed
        for valid_scope in [
            "architecture",
            "implementation",
            "release",
            "product-strategy",
        ] {
            let args = build_review_forward_args(
                "board",
                &ws,
                valid_scope,
                Some(ReviewFormat::Json),
                Some(&out),
                false,
                None,
                None,
                &["--strict".to_string()],
            )
            .expect("valid board scope must succeed");
            assert_eq!(
                args,
                vec![
                    "board",
                    "--workspace",
                    "/tmp/example-ws",
                    "--scope",
                    valid_scope,
                    "--format",
                    "json",
                    "--out-dir",
                    "/tmp/review-out",
                    "--strict",
                ]
            );
        }

        // Invalid board scopes MUST fail closed
        for bad_scope in ["", "   ", "security", "Architecture", "all", "../escape"] {
            let err = build_review_forward_args(
                "board",
                &ws,
                bad_scope,
                None,
                None,
                false,
                None,
                None,
                &[],
            )
            .expect_err("invalid board scope must fail closed");
            assert!(
                err.contains("invalid `--scope`") || err.contains("must be non-empty"),
                "unexpected error for `{bad_scope}`: {err}"
            );
        }

        // Craft builds clean forward args with optional diff/base/max-files/format/out_dir and extra args
        let craft_args = build_review_forward_args(
            "craft",
            &ws,
            "implementation",
            Some(ReviewFormat::Markdown),
            None,
            true,
            Some("HEAD~1"),
            Some(50),
            &["--round".to_string(), "3".to_string()],
        )
        .expect("craft forward args should succeed");
        assert_eq!(
            craft_args,
            vec![
                "craft",
                "--workspace",
                "/tmp/example-ws",
                "--scope",
                "implementation",
                "--format",
                "markdown",
                "--diff",
                "--base",
                "HEAD~1",
                "--max-files",
                "50",
                "--round",
                "3",
            ]
        );

        // Clap CLI parser accepts craft & board with diff, base/base-ref, max-files, and trailing extra args
        let parsed_board = Cli::try_parse_from([
            "riffty",
            "review",
            "board",
            "--workspace",
            "/tmp/example-ws",
            "--scope",
            "product-strategy",
            "--format",
            "json",
            "--out-dir",
            "/tmp/review-out",
            "--diff",
            "--base-ref",
            "origin/main",
            "--max-files",
            "25",
            "--extra-flag",
            "val",
        ])
        .expect("cli should parse review board");
        match parsed_board.command {
            Commands::Review(ReviewArgs {
                layer:
                    ReviewLayerCommand::Board {
                        workspace,
                        scope,
                        format,
                        out_dir,
                        diff,
                        base,
                        max_files,
                        args,
                    },
            }) => {
                assert_eq!(workspace, PathBuf::from("/tmp/example-ws"));
                assert_eq!(scope, "product-strategy");
                assert_eq!(format, Some(ReviewFormat::Json));
                assert_eq!(out_dir, Some(PathBuf::from("/tmp/review-out")));
                assert!(diff);
                assert_eq!(base.as_deref(), Some("origin/main"));
                assert_eq!(max_files, Some(25));
                assert_eq!(args, vec!["--extra-flag", "val"]);
            }
            other => panic!("expected Commands::Review(Board), got {other:?}"),
        }

        let parsed_craft = Cli::try_parse_from([
            "rfft",
            "review",
            "craft",
            "--workspace",
            "/tmp/example-ws",
            "--scope",
            "implementation",
            "--format",
            "markdown",
            "--diff",
            "--base",
            "HEAD~2",
            "--max-files",
            "40",
        ])
        .expect("rfft alias should parse review craft identically");
        match parsed_craft.command {
            Commands::Review(ReviewArgs {
                layer:
                    ReviewLayerCommand::Craft {
                        workspace,
                        scope,
                        format,
                        out_dir,
                        diff,
                        base,
                        max_files,
                        args,
                    },
            }) => {
                assert_eq!(workspace, PathBuf::from("/tmp/example-ws"));
                assert_eq!(scope, "implementation");
                assert_eq!(format, Some(ReviewFormat::Markdown));
                assert_eq!(out_dir, None);
                assert!(diff);
                assert_eq!(base.as_deref(), Some("HEAD~2"));
                assert_eq!(max_files, Some(40));
                assert!(args.is_empty());
            }
            other => panic!("expected Commands::Review(Craft), got {other:?}"),
        }
    }

    #[test]
    fn rsi_p1_04_and_p2_02_and_p2_03_cli_parsing_variadic_paths_profile_and_verify() {
        // 0 paths -> empty vec (defaults to `.` in run_check)
        let c0 = Cli::try_parse_from(["riffty", "check"]).expect("0 paths ok");
        match c0.command {
            Commands::Check(args) => {
                assert!(args.paths.is_empty());
                assert_eq!(args.profile, CheckProfile::All);
            }
            other => panic!("expected Check, got {other:?}"),
        }

        // Multiple variadic paths + --profile bug-hunt
        let c_multi = Cli::try_parse_from([
            "riffty",
            "check",
            "--profile",
            "bug-hunt",
            "src/a.py",
            "src/b.ts",
            "pkg/",
        ])
        .expect("variadic paths + profile ok");
        match c_multi.command {
            Commands::Check(args) => {
                assert_eq!(
                    args.paths,
                    vec![
                        PathBuf::from("src/a.py"),
                        PathBuf::from("src/b.ts"),
                        PathBuf::from("pkg/"),
                    ]
                );
                assert_eq!(args.profile, CheckProfile::BugHunt);
            }
            other => panic!("expected Check, got {other:?}"),
        }

        // Profile filtering: bug-hunt suppresses style/perf noise (RFT-118, JSTS-CLONE-001, JSTS-DUP-AWAIT-001)
        // while keeping correctness rules (RFT-004, F821, PARSE_ERROR, bug-hunt AST rules)
        assert!(!CheckProfile::BugHunt.allows_rule("RFT-118", "warnings-warn-missing-stacklevel"));
        assert!(!CheckProfile::BugHunt.allows_rule("JSTS-CLONE-001", "json-clone"));
        assert!(!CheckProfile::BugHunt.allows_rule("JSTS-DUP-AWAIT-001", "redundant-return-await"));
        assert!(CheckProfile::All.allows_rule("JSTS-CLONE-001", "json-clone"));
        assert!(CheckProfile::Perf.allows_rule("JSTS-CLONE-001", "json-clone"));
        assert!(CheckProfile::BugHunt.allows_rule("RFT-004", "unawaited-coroutine"));
        assert!(CheckProfile::BugHunt.allows_rule("F821", "undefined-name"));
        assert!(CheckProfile::BugHunt.allows_rule("PARSE_ERROR", "parse-error"));
        assert!(CheckProfile::All.allows_rule("RFT-118", "warnings-warn-missing-stacklevel"));
        assert!(CheckProfile::Security.allows_rule("JSTS-SEC-001", "eval-injection"));
        assert!(!CheckProfile::Security.allows_rule("RFT-118", "warnings-warn-missing-stacklevel"));
        assert!(CheckProfile::Perf.allows_rule("JAVA-BIGDEC-001", "bigdecimal-double"));

        // Verify: positional variadic paths + backward-compat --target + --patch + --docker-container
        let v_pos = Cli::try_parse_from([
            "riffty",
            "verify",
            "src/a.py",
            "src/b.py",
            "--target",
            "src/c.py",
            "--patch",
            "fix.diff",
            "--docker-container",
            "ctr-42",
        ])
        .expect("verify variadic + patch + docker-container ok");
        match v_pos.command {
            Commands::Verify(args) => {
                assert_eq!(
                    args.paths,
                    vec![PathBuf::from("src/a.py"), PathBuf::from("src/b.py")]
                );
                assert_eq!(args.targets, vec![PathBuf::from("src/c.py")]);
                assert_eq!(args.patch, Some(PathBuf::from("fix.diff")));
                assert_eq!(args.docker_container.as_deref(), Some("ctr-42"));
            }
            other => panic!("expected Verify, got {other:?}"),
        }
    }

    #[test]
    fn rsi_p1_06_is_test_file_path_covers_dunder_tests_and_mts_cts_specs() {
        assert!(is_test_file_path(Path::new("src/__tests__/helper.ts")));
        assert!(is_test_file_path(Path::new("pkg/__tests__/sub/util.mts")));
        assert!(is_test_file_path(Path::new("pkg/__tests__/util.cts")));
        assert!(is_test_file_path(Path::new("a/b/foo.spec.mts")));
        assert!(is_test_file_path(Path::new("a/b/foo.test.mts")));
        assert!(is_test_file_path(Path::new("a/b/foo.spec.cts")));
        assert!(is_test_file_path(Path::new("a/b/foo.test.cts")));
        assert!(is_test_file_path(Path::new("a/b/foo.spec.js")));
        assert!(is_test_file_path(Path::new("a/b/foo.test.js")));
        assert!(is_test_file_path(Path::new("a/b/foo.spec.ts")));
        assert!(is_test_file_path(Path::new("a/b/foo.test.ts")));
        assert!(!is_test_file_path(Path::new("src/index.ts")));
        assert!(!is_test_file_path(Path::new("src/__tests__/README.md")));
    }

    #[test]
    fn check_rules_supports_single_file_directory_and_repeated_flags() {
        let ws = make_temp_dir("rules_multi");
        let rules_dir = ws.join("custom_rules");
        let nested_dir = rules_dir.join("nested");
        std::fs::create_dir_all(&nested_dir).unwrap();

        let single_file = ws.join("standalone.yml");
        std::fs::write(
            &single_file,
            scaffold_rule_yaml("standalone", Language::Python),
        )
        .unwrap();

        let file_z = rules_dir.join("z_last.yml");
        let file_a = rules_dir.join("a_first.yaml");
        let file_nested = nested_dir.join("b_nested.yml");
        let ignored_txt = rules_dir.join("README.txt");

        std::fs::write(&file_z, scaffold_rule_yaml("z-last", Language::Python)).unwrap();
        std::fs::write(&file_a, scaffold_rule_yaml("a-first", Language::Python)).unwrap();
        std::fs::write(
            &file_nested,
            scaffold_rule_yaml("b-nested", Language::Python),
        )
        .unwrap();
        std::fs::write(&ignored_txt, "not a yaml rule file").unwrap();

        // (a) Single file works (CLI parsing + loading)
        let parsed_single =
            Cli::try_parse_from(["riffty", "check", "--rules", single_file.to_str().unwrap()])
                .expect("single --rules should parse");
        match parsed_single.command {
            Commands::Check(args) => assert_eq!(args.rules, vec![single_file.clone()]),
            other => panic!("expected Check, got {other:?}"),
        }

        let mut py_single: Vec<Box<dyn RulePlugin>> = Vec::new();
        let mut jsts_single = Vec::new();
        let mut java_single = Vec::new();
        let mut rust_single = Vec::new();
        let mut go_single = Vec::new();
        let mut csharp_single = Vec::new();
        let mut zig_single = Vec::new();
        let mut cpp_single = Vec::new();
        let mut loaded_single = Vec::new();
        load_rules_from_inputs(
            std::slice::from_ref(&single_file),
            &ws,
            &mut py_single,
            &mut jsts_single,
            &mut java_single,
            &mut rust_single,
            &mut go_single,
            &mut csharp_single,
            &mut zig_single,
            &mut cpp_single,
            &mut loaded_single,
        )
        .expect("single file should load");
        assert_eq!(loaded_single, vec![single_file.clone()]);
        assert_eq!(
            py_single.iter().map(|r| r.id()).collect::<Vec<_>>(),
            vec!["CUSTOM-STANDALONE-001"]
        );

        // (b) Directory loads all .yml/.yaml files recursively in deterministic lexicographical order
        let expanded_dir =
            expand_rule_inputs(std::slice::from_ref(&rules_dir)).expect("dir should expand");
        assert_eq!(
            expanded_dir,
            vec![file_a.clone(), file_nested.clone(), file_z.clone()]
        );

        let mut py_dir: Vec<Box<dyn RulePlugin>> = Vec::new();
        let mut jsts_dir = Vec::new();
        let mut java_dir = Vec::new();
        let mut rust_dir = Vec::new();
        let mut go_dir = Vec::new();
        let mut csharp_dir = Vec::new();
        let mut zig_dir = Vec::new();
        let mut cpp_dir = Vec::new();
        let mut loaded_dir = Vec::new();
        load_rules_from_inputs(
            std::slice::from_ref(&rules_dir),
            &ws,
            &mut py_dir,
            &mut jsts_dir,
            &mut java_dir,
            &mut rust_dir,
            &mut go_dir,
            &mut csharp_dir,
            &mut zig_dir,
            &mut cpp_dir,
            &mut loaded_dir,
        )
        .expect("directory should load");
        assert_eq!(
            py_dir.iter().map(|r| r.id()).collect::<Vec<_>>(),
            vec![
                "CUSTOM-A_FIRST-001",
                "CUSTOM-B_NESTED-001",
                "CUSTOM-Z_LAST-001",
            ]
        );

        // (c) Repeated --rules flags merge cleanly (and deduplicate overlapping files)
        let parsed_repeated = Cli::try_parse_from([
            "riffty",
            "check",
            "--rules",
            single_file.to_str().unwrap(),
            "--rules",
            rules_dir.to_str().unwrap(),
            "--rules",
            file_a.to_str().unwrap(),
        ])
        .expect("repeated --rules should parse");
        let repeated_inputs = match parsed_repeated.command {
            Commands::Check(args) => args.rules,
            other => panic!("expected Check, got {other:?}"),
        };
        assert_eq!(
            repeated_inputs,
            vec![single_file.clone(), rules_dir.clone(), file_a.clone()]
        );

        let mut py_merged: Vec<Box<dyn RulePlugin>> = Vec::new();
        let mut jsts_merged = Vec::new();
        let mut java_merged = Vec::new();
        let mut rust_merged = Vec::new();
        let mut go_merged = Vec::new();
        let mut csharp_merged = Vec::new();
        let mut zig_merged = Vec::new();
        let mut cpp_merged = Vec::new();
        let mut loaded_merged = Vec::new();
        load_rules_from_inputs(
            &repeated_inputs,
            &ws,
            &mut py_merged,
            &mut jsts_merged,
            &mut java_merged,
            &mut rust_merged,
            &mut go_merged,
            &mut csharp_merged,
            &mut zig_merged,
            &mut cpp_merged,
            &mut loaded_merged,
        )
        .expect("repeated --rules should merge cleanly");
        assert_eq!(
            loaded_merged,
            vec![
                single_file.clone(),
                file_a.clone(),
                file_nested.clone(),
                file_z.clone(),
            ]
        );
        assert_eq!(
            py_merged.iter().map(|r| r.id()).collect::<Vec<_>>(),
            vec![
                "CUSTOM-STANDALONE-001",
                "CUSTOM-A_FIRST-001",
                "CUSTOM-B_NESTED-001",
                "CUSTOM-Z_LAST-001",
            ]
        );

        // (d) Missing path returns a clear error, and malformed YAML returns a parse error
        let missing = ws.join("does_not_exist.yml");
        let missing_err = expand_rule_inputs(std::slice::from_ref(&missing))
            .expect_err("missing rules path must return error");
        assert!(
            missing_err.contains("does not exist") && missing_err.contains("does_not_exist.yml"),
            "unexpected missing path error: {missing_err}"
        );

        let broken_yaml = ws.join("broken.yml");
        std::fs::write(&broken_yaml, "rules:\n  - id: [unterminated\n").unwrap();
        let mut py_err: Vec<Box<dyn RulePlugin>> = Vec::new();
        let mut jsts_err = Vec::new();
        let mut java_err = Vec::new();
        let mut rust_err = Vec::new();
        let mut go_err = Vec::new();
        let mut csharp_err = Vec::new();
        let mut zig_err = Vec::new();
        let mut cpp_err = Vec::new();
        let mut loaded_err = Vec::new();
        let parse_err = load_rules_from_inputs(
            std::slice::from_ref(&broken_yaml),
            &ws,
            &mut py_err,
            &mut jsts_err,
            &mut java_err,
            &mut rust_err,
            &mut go_err,
            &mut csharp_err,
            &mut zig_err,
            &mut cpp_err,
            &mut loaded_err,
        )
        .expect_err("malformed YAML must return parse error");
        assert!(!parse_err.is_empty(), "expected non-empty YAML parse error");

        let _ = std::fs::remove_dir_all(&ws);
    }

    #[test]
    fn cli_help_exposes_grouped_check_headings_ab_clarification_and_review_flags() {
        use clap::CommandFactory;
        let mut cmd = Cli::command();

        let check_help = cmd
            .find_subcommand_mut("check")
            .expect("check subcommand exists")
            .render_long_help()
            .to_string();
        for heading in [
            "Core:",
            "Diff & Scoping:",
            "Rules & Profiles:",
            "Advanced / Runtime:",
        ] {
            assert!(
                check_help.contains(heading),
                "expected `{heading}` section in `riffty check --help`, got:\n{check_help}"
            );
        }

        let ab_help = cmd
            .find_subcommand_mut("ab")
            .expect("ab subcommand exists")
            .render_long_help()
            .to_string();
        assert!(
            ab_help.contains("riffty-ab") && ab_help.contains("unified"),
            "expected `riffty ab --help` to clarify delegation to `riffty-ab`, got:\n{ab_help}"
        );

        let review_cmd = cmd
            .find_subcommand_mut("review")
            .expect("review subcommand exists");
        for layer in ["craft", "board"] {
            let layer_help = review_cmd
                .find_subcommand_mut(layer)
                .unwrap_or_else(|| panic!("review {layer} subcommand exists"))
                .render_long_help()
                .to_string();
            for flag in ["--diff", "--base", "--max-files"] {
                assert!(
                    layer_help.contains(flag),
                    "expected `{flag}` in `riffty review {layer} --help`, got:\n{layer_help}"
                );
            }
        }
    }
}
