use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Input specification for a deterministic 5-gate issue verification run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRequest {
    /// Root directory of the target repository.
    pub repo_root: PathBuf,
    /// Target source file(s) to verify and remediate (absolute or relative to `repo_root`).
    pub targets: Vec<PathBuf>,
    /// Primary symbol name (method, function, or class) to check production reachability for.
    pub symbol: Option<String>,
    /// Optional rule ID or category hint (e.g. `JAVA-BIGDEC-001`, `JAVA-YAML-LOCALE-UPPER-001`, `JAVA-YAML-CHARSET-ISR-001`).
    pub rule_id: Option<String>,
    /// Optional custom Refaster YAML rule pack passed to `riffty check --rules`.
    pub rules_path: Option<PathBuf>,
    /// Shell command that reproduces the bug on the baseline (MUST FAIL before fix, MUST PASS after fix).
    pub repro_cmd: Option<String>,
    /// Optional upstream unit test command run after `--fix` to prove zero regressions.
    pub upstream_test_cmd: Option<String>,
    /// Path to the `riffty` executable (defaults to current executable or `riffty` on `PATH`).
    pub riffty_bin: Option<PathBuf>,
    /// Restore modified target files to their original contents after verification finishes.
    pub restore_after: bool,
    /// Optional unified diff patch file to apply in Gate 4 instead of `riffty check --fix`.
    #[serde(default)]
    pub patch_file: Option<PathBuf>,
    /// Optional running Docker container ID/name to execute 4-step verification inside via `docker exec`.
    #[serde(default)]
    pub docker_container: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus {
    Pass,
    Warn,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityClass {
    ProdReachable,
    PublicApiOnly,
    InternalOnly,
    TestOrDeadOnly,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachabilityReport {
    pub status: GateStatus,
    pub classification: ReachabilityClass,
    pub symbol: Option<String>,
    pub target_in_production_tree: bool,
    pub is_public_symbol: bool,
    pub production_caller_files: Vec<String>,
    pub test_caller_files: Vec<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeApplicability {
    ActiveOnTargetRuntime,
    DefensiveOnly,
    NotApplicable,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeReport {
    pub status: GateStatus,
    pub applicability: RuntimeApplicability,
    pub detected_ecosystem: Option<String>,
    pub declared_runtime: Option<String>,
    pub manifest_path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainHazardStatus {
    ActiveRealDomain,
    LatentOnly,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RealDomainReport {
    pub status: GateStatus,
    pub hazard: DomainHazardStatus,
    pub matched_literals: Vec<String>,
    pub inspected_literals: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub command: String,
    pub exit_code: i32,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproGateReport {
    pub status: GateStatus,
    pub pre_fix: Option<CommandOutcome>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixGateReport {
    pub status: GateStatus,
    pub files_mutated: Vec<String>,
    pub riffty_outcome: Option<CommandOutcome>,
    pub post_fix_repro: Option<CommandOutcome>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegressionReport {
    pub status: GateStatus,
    pub outcome: Option<CommandOutcome>,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PriorityTier {
    P0,
    P1,
    P2,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    ConfirmedProductionBug,
    ConfirmedPublicApiBug,
    LatentOrDefensive,
    RejectedTestOnly,
    RejectedNotReproducible,
    RejectedNoFixApplied,
    RejectedRegression,
}

/// Full deterministic 5-gate verification report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub repo_root: String,
    pub targets: Vec<String>,
    pub rule_id: Option<String>,
    pub gate1_reachability: ReachabilityReport,
    pub gate2_runtime: RuntimeReport,
    pub gate2b_real_domain: RealDomainReport,
    pub gate3_pre_fix_repro: ReproGateReport,
    pub gate4_deterministic_fix: FixGateReport,
    pub gate5_upstream_regression: RegressionReport,
    pub priority: PriorityTier,
    pub verdict: Verdict,
    pub summary: String,
}
