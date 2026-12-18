//! Versioned Component Contract schema (`riffty-contract/v1`) and deterministic report structures.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

pub const SUPPORTED_CONTRACT_VERSION: &str = "riffty-contract/v1";
pub const DEFAULT_CONTRACT_FILENAME: &str = "riffty.contract.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComponentContract {
    pub component_id: String,
    pub name: String,
    pub version: String,
    pub contract_version: String,
    pub core_compatibility: String,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub dependencies: Vec<DependencySpec>,
    #[serde(default)]
    pub optional_dependencies: Vec<DependencySpec>,
    #[serde(default)]
    pub runtime: Option<RuntimeSpec>,
    #[serde(default)]
    pub config_schema: Option<String>,
    #[serde(default)]
    pub io_schemas: Option<IoSchemasSpec>,
    #[serde(default)]
    pub cli_commands: Vec<CliCommandSpec>,
    #[serde(default)]
    pub exit_codes: BTreeMap<String, String>,
    #[serde(default)]
    pub api_endpoints: Vec<ApiEndpointSpec>,
    #[serde(default)]
    pub execution_requirements: Option<ExecutionRequirementsSpec>,
    #[serde(default)]
    pub resource_requirements: Option<ResourceRequirementsSpec>,
    #[serde(default)]
    pub security_requirements: Option<SecurityRequirementsSpec>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub external_integrations: Vec<String>,
    #[serde(default)]
    pub health_check: Option<HealthCheckSpec>,
    #[serde(default)]
    pub cancellation_timeout: Option<CancellationTimeoutSpec>,
    #[serde(default)]
    pub idempotency: Option<IdempotencySpec>,
    #[serde(default)]
    pub evidence_format: Option<EvidenceFormatSpec>,
    pub license: LicenseSpec,
    #[serde(default)]
    pub packaging: Option<PackagingSpec>,
    pub lifecycle_status: String,
    #[serde(default)]
    pub migration_target: Option<String>,
    #[serde(default)]
    pub docs: Option<DocsSpec>,
    #[serde(flatten)]
    pub extra_fields: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DependencySpec {
    pub id: String,
    pub version_range: String,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeSpec {
    pub language: String,
    #[serde(default)]
    pub min_version: Option<String>,
    #[serde(default)]
    pub required_binaries: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IoSchemasSpec {
    #[serde(default)]
    pub input: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub wire_contracts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CliCommandSpec {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub probe_cmd: Option<String>,
    #[serde(default)]
    pub expected_exit_code: Option<i32>,
    #[serde(default)]
    pub expect_json: bool,
    #[serde(default)]
    pub required_json_keys: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiEndpointSpec {
    pub method: String,
    pub path: String,
    pub version: String,
    pub auth_required: bool,
    #[serde(default)]
    pub spec_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExecutionRequirementsSpec {
    #[serde(default)]
    pub standalone: bool,
    #[serde(default)]
    pub network_required: bool,
    #[serde(default)]
    pub cloud_required: bool,
    #[serde(default)]
    pub build_check_cmd: Option<String>,
    #[serde(default)]
    pub init_check_cmd: Option<String>,
    #[serde(default)]
    pub artifact_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceRequirementsSpec {
    #[serde(default)]
    pub min_memory_mb: Option<u64>,
    #[serde(default)]
    pub max_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityRequirementsSpec {
    #[serde(default)]
    pub fail_closed: bool,
    #[serde(default)]
    pub trust_boundaries: Vec<String>,
    #[serde(default)]
    pub secret_free_manifests: bool,
    #[serde(default)]
    pub authz_enforced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HealthCheckSpec {
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CancellationTimeoutSpec {
    #[serde(default)]
    pub supports_sigterm: bool,
    #[serde(default)]
    pub default_timeout_ms: Option<u64>,
    #[serde(default)]
    pub cancel_probe_cmd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdempotencySpec {
    #[serde(default)]
    pub guaranteed: bool,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvidenceFormatSpec {
    pub format: String,
    #[serde(default)]
    pub sha256_attested: bool,
    #[serde(default)]
    pub schema_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseDistribution {
    OpenSource,
    Proprietary,
    /// Unrecognized value preserved so Level 1 validation can emit a structured
    /// `L1-LICENSE-DISTRIBUTION` failure instead of aborting JSON deserialization.
    Unknown(String),
}

impl LicenseDistribution {
    pub const VALID_VALUES: &'static [&'static str] = &["open-source", "proprietary"];

    pub fn as_str(&self) -> &str {
        match self {
            Self::OpenSource => "open-source",
            Self::Proprietary => "proprietary",
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    pub fn is_valid(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }
}

impl std::fmt::Display for LicenseDistribution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for LicenseDistribution {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LicenseDistribution {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "open-source" => Self::OpenSource,
            "proprietary" => Self::Proprietary,
            _ => Self::Unknown(raw),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LicenseSpec {
    pub spdx: String,
    pub distribution: LicenseDistribution,
    #[serde(default)]
    pub license_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackagingSpec {
    pub ecosystem: String,
    pub package_name: String,
    #[serde(default)]
    pub manifest_file: Option<String>,
    #[serde(default)]
    pub artifact_id: Option<String>,
    #[serde(default)]
    pub repository: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DocsSpec {
    #[serde(default)]
    pub readme: Option<String>,
    #[serde(default)]
    pub references: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContractVerdict {
    Pass,
    Fail,
    Incomplete,
    Blocked,
}

impl ContractVerdict {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Pass => 0,
            Self::Fail => 1,
            Self::Incomplete => 2,
            Self::Blocked => 3,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub check_id: String,
    pub level: u8,
    pub dimension: String,
    pub status: CheckStatus,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LevelSummary {
    pub level: u8,
    pub name: String,
    pub verdict: ContractVerdict,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompatibilityFinding {
    pub code: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractCheckReport {
    pub component_id: String,
    pub component_version: String,
    pub contract_version: String,
    pub verification_level_requested: u8,
    pub verification_level_reached: u8,
    pub tool_version: String,
    pub timestamp_utc: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_reference: Option<String>,
    pub verdict: ContractVerdict,
    pub deterministic_sha256: String,
    pub checks_executed: usize,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub checks_skipped: usize,
    pub level_summaries: Vec<LevelSummary>,
    pub checks: Vec<CheckResult>,
    pub warnings: Vec<String>,
    pub compatibility_findings: Vec<CompatibilityFinding>,
    pub evidence_references: Vec<String>,
}

/// Reproducible baseline snapshot produced by `riffty contract snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractBaselineSnapshot {
    pub snapshot_version: String,
    pub captured_by_tool_version: String,
    pub contract: ComponentContract,
    pub contract_sha256: String,
}
