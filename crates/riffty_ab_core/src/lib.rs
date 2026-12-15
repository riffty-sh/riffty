pub mod manifest;
pub mod parsers;
pub mod report;
pub mod scanner;
pub mod stats;
pub mod vendored;
pub mod verdict;

pub use manifest::{
    AbManifest, CURRENT_SCHEMA_VERSION, CaseKind, OracleMode, PerfConfig, RepoConfig,
    RifftyConfig, TargetTier, TestConfig, TestParserKind, detect_oracle_mode, infer_target_tier,
};
pub use parsers::{TestOutcome, TestRunSummary};
pub use report::{AbReport, render_ab_report_md, render_pr_for_review_md, verify_report_integrity};
pub use scanner::{
    DetectedTestRunner, RawDiagnostic, ScanCandidate, ScanReport, build_manifest_from_scan,
    detect_test_runner, rank_diagnostics,
};
pub use stats::{
    DEFAULT_GUARD_NOISE_FLOOR_PCT, EffectClassification, PerfComparison, SampleStats,
    classify_effect, compute_perf_comparison, compute_stats, extract_metric_value,
    is_statistically_significant_improvement, is_statistically_significant_regression,
    paired_diff_ci95_and_p_value, student_t_two_sided_p_value, welch_diff_ci95_and_p_value,
};
pub use vendored::{VendoredMatch, classify_vendored_or_generated};
pub use verdict::{
    BaselineAttestation, TestComparison, TreatmentSummary, Verdict, compare_test_runs,
    compute_sha256_hex, evaluate_verdict, evaluate_verdict_strict,
};
