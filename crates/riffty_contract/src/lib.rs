//! Deterministic Riffty Component Contract Standard (`riffty-contract/v1`) and 5-level verifier.

pub mod engine;
pub mod model;
pub mod semver_range;

pub use engine::{
    ContractCheckRequest, capture_baseline_snapshot, format_text_report, run_contract_check,
};
pub use model::{
    CheckResult, CheckStatus, CompatibilityFinding, ComponentContract, ContractBaselineSnapshot,
    ContractCheckReport, ContractVerdict, DEFAULT_CONTRACT_FILENAME, LevelSummary,
    LicenseDistribution, SUPPORTED_CONTRACT_VERSION,
};
