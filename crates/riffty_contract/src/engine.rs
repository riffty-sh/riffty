//! Deterministic 5-level fail-closed component contract verification engine.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::model::{
    CheckResult, CheckStatus, CompatibilityFinding, ComponentContract, ContractBaselineSnapshot,
    ContractCheckReport, ContractVerdict, DEFAULT_CONTRACT_FILENAME, LevelSummary,
    SUPPORTED_CONTRACT_VERSION,
};
use crate::semver_range::{SemVer, matches_range};

const VALID_INTERFACES: &[&str] = &[
    "cli",
    "library",
    "api",
    "http_api",
    "mcp",
    "docs",
    "schema",
    "plugin",
    "service",
    "pack",
    "assets",
    "packaging",
    "daemon",
];
const VALID_LIFECYCLE_STATUSES: &[&str] = &[
    "active",
    "incubating",
    "experimental",
    "deprecated",
    "archived",
];
const FORBIDDEN_PERMISSIONS: &[&str] = &[
    "*",
    "admin:*",
    "unrestricted",
    "self:approve",
    "rule:self_approve",
    "fs:write:unbounded",
];
const KNOWN_WIRE_CONTRACTS: &[&str] = &[
    "spec.dag.v2",
    "code.static_check.v1",
    "trace.verify.v1",
    "perf.alloc.v1",
    "security.license_sbom.v1",
    "riffty-contract/v1",
    "handover.v1",
    "decision-shield.v1",
    "ledger.event.v1",
    "specialist-review.v1",
    "executive-review.v1",
    "rsi-proposal.v1",
    "memory-interaction.v1",
];

#[derive(Debug, Clone)]
pub struct ContractCheckRequest {
    pub component_root: PathBuf,
    pub manifest_path: Option<PathBuf>,
    pub max_level: u8,
    pub core_version: String,
    pub baseline_path: Option<PathBuf>,
    pub strict_levels: bool,
    pub require_riffty_prefix: bool,
}

impl Default for ContractCheckRequest {
    fn default() -> Self {
        Self {
            component_root: PathBuf::from("."),
            manifest_path: None,
            max_level: 1,
            core_version: env!("CARGO_PKG_VERSION").to_string(),
            baseline_path: None,
            strict_levels: false,
            require_riffty_prefix: false,
        }
    }
}

pub fn capture_baseline_snapshot(
    component_root: &Path,
    manifest_override: Option<&Path>,
) -> Result<ContractBaselineSnapshot, String> {
    let manifest_path = resolve_manifest_path(component_root, manifest_override);
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let contract: ComponentContract = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid contract JSON in {}: {e}", manifest_path.display()))?;
    let hash = sha256_hex(raw.as_bytes());
    Ok(ContractBaselineSnapshot {
        snapshot_version: "riffty-contract-baseline/v1".to_string(),
        captured_by_tool_version: env!("CARGO_PKG_VERSION").to_string(),
        contract,
        contract_sha256: hash,
    })
}

pub fn run_contract_check(req: &ContractCheckRequest) -> ContractCheckReport {
    let requested_level = req.max_level.clamp(1, 5);
    let manifest_path = resolve_manifest_path(&req.component_root, req.manifest_path.as_deref());
    let timestamp_utc = current_utc_rfc3339();
    let tool_version = env!("CARGO_PKG_VERSION").to_string();

    let mut checks: Vec<CheckResult> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut compatibility_findings: Vec<CompatibilityFinding> = Vec::new();
    let mut evidence_references: Vec<String> = vec![manifest_path.display().to_string()];

    // Step 0: Manifest existence & parse
    let raw_manifest = match fs::read_to_string(&manifest_path) {
        Ok(content) => {
            push_pass(
                &mut checks,
                1,
                "manifest_schema",
                "L1-MANIFEST-EXISTS",
                format!("Found contract manifest at {}", manifest_path.display()),
            );
            content
        }
        Err(err) => {
            push_fail(
                &mut checks,
                1,
                "manifest_schema",
                "L1-MANIFEST-EXISTS",
                format!(
                    "Contract manifest missing or unreadable at {}: {err}",
                    manifest_path.display()
                ),
            );
            return finalize_report(
                "unknown".to_string(),
                "0.0.0".to_string(),
                "unknown".to_string(),
                requested_level,
                tool_version,
                timestamp_utc,
                req.baseline_path.as_ref().map(|p| p.display().to_string()),
                checks,
                warnings,
                compatibility_findings,
                evidence_references,
                req.strict_levels,
                true,
            );
        }
    };

    let manifest_sha = sha256_hex(raw_manifest.as_bytes());
    evidence_references.push(format!("manifest_sha256:{manifest_sha}"));

    let contract: ComponentContract = match serde_json::from_str(&raw_manifest) {
        Ok(parsed) => {
            push_pass(
                &mut checks,
                1,
                "manifest_schema",
                "L1-SCHEMA-PARSE",
                "Parsed component contract JSON structure successfully",
            );
            parsed
        }
        Err(err) => {
            push_fail(
                &mut checks,
                1,
                "manifest_schema",
                "L1-SCHEMA-PARSE",
                format!("Contract manifest violates schema types or mandatory fields: {err}"),
            );
            return finalize_report(
                "invalid".to_string(),
                "0.0.0".to_string(),
                "unknown".to_string(),
                requested_level,
                tool_version,
                timestamp_utc,
                req.baseline_path.as_ref().map(|p| p.display().to_string()),
                checks,
                warnings,
                compatibility_findings,
                evidence_references,
                req.strict_levels,
                false,
            );
        }
    };

    // Level 1: Static Contract Check
    run_level_1(
        req,
        &contract,
        &raw_manifest,
        &mut checks,
        &mut warnings,
        &mut compatibility_findings,
    );

    // Level 2: Build and Package Check
    if requested_level >= 2 {
        run_level_2(req, &contract, &mut checks, &mut evidence_references);
    }

    // Level 3: Executable Contract Check
    if requested_level >= 3 {
        run_level_3(req, &contract, &mut checks, &mut evidence_references);
    }

    // Level 4: Platform Integration Check
    if requested_level >= 4 {
        run_level_4(req, &contract, &mut checks, &mut compatibility_findings);
    }

    // Level 5: Security and Compatibility Check
    if requested_level >= 5 {
        run_level_5(
            req,
            &contract,
            &mut checks,
            &mut warnings,
            &mut compatibility_findings,
            &mut evidence_references,
        );
    }

    finalize_report(
        contract.component_id,
        contract.version,
        contract.contract_version,
        requested_level,
        tool_version,
        timestamp_utc,
        req.baseline_path.as_ref().map(|p| p.display().to_string()),
        checks,
        warnings,
        compatibility_findings,
        evidence_references,
        req.strict_levels,
        false,
    )
}

fn run_level_1(
    req: &ContractCheckRequest,
    contract: &ComponentContract,
    raw_manifest: &str,
    checks: &mut Vec<CheckResult>,
    warnings: &mut Vec<String>,
    compatibility_findings: &mut Vec<CompatibilityFinding>,
) {
    // 1. Contract version
    if contract.contract_version == SUPPORTED_CONTRACT_VERSION {
        push_pass(
            checks,
            1,
            "manifest_schema",
            "L1-CONTRACT-VERSION",
            format!("Supported contract version `{SUPPORTED_CONTRACT_VERSION}`"),
        );
    } else {
        push_fail(
            checks,
            1,
            "manifest_schema",
            "L1-CONTRACT-VERSION",
            format!(
                "Unsupported contract_version `{}`; expected `{SUPPORTED_CONTRACT_VERSION}`",
                contract.contract_version
            ),
        );
    }

    // 2. Unknown critical fields
    let critical_unknown: Vec<&String> = contract
        .extra_fields
        .keys()
        .filter(|k| k.starts_with("critical_") || k.starts_with("x_critical_"))
        .collect();
    if critical_unknown.is_empty() {
        for key in contract.extra_fields.keys() {
            warnings.push(format!("Unrecognized optional field in contract: `{key}`"));
        }
        push_pass(
            checks,
            1,
            "manifest_schema",
            "L1-UNKNOWN-CRITICAL-FIELDS",
            "No unsupported critical fields present",
        );
    } else {
        push_fail(
            checks,
            1,
            "manifest_schema",
            "L1-UNKNOWN-CRITICAL-FIELDS",
            format!(
                "Unsupported critical fields rejected (fail-closed): {:?}",
                critical_unknown
            ),
        );
    }

    // 3. Component ID & Naming convention
    let id_valid = !contract.component_id.is_empty()
        && contract
            .component_id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !id_valid {
        push_fail(
            checks,
            1,
            "identity_packaging",
            "L1-COMPONENT-ID",
            format!(
                "Invalid component_id `{}`: must be non-empty lowercase kebab-case",
                contract.component_id
            ),
        );
    } else if contract.component_id == "riffty" || contract.component_id.starts_with("riffty-") {
        push_pass(
            checks,
            1,
            "identity_packaging",
            "L1-COMPONENT-ID",
            format!(
                "Component ID `{}` conforms to `riffty-{{suffix}}` standard",
                contract.component_id
            ),
        );
    } else if let Some(target) = &contract.migration_target {
        if target.starts_with("riffty-") {
            if req.require_riffty_prefix {
                push_fail(
                    checks,
                    1,
                    "identity_packaging",
                    "L1-COMPONENT-ID",
                    format!(
                        "Component ID `{}` requires migration to `{target}` under strict naming",
                        contract.component_id
                    ),
                );
            } else {
                warnings.push(format!(
                    "Component `{}` is a legacy name with planned migration_target `{target}`",
                    contract.component_id
                ));
                push_pass(
                    checks,
                    1,
                    "identity_packaging",
                    "L1-COMPONENT-ID",
                    format!(
                        "Legacy component ID `{}` has documented migration_target `{target}`",
                        contract.component_id
                    ),
                );
            }
        } else {
            push_fail(
                checks,
                1,
                "identity_packaging",
                "L1-COMPONENT-ID",
                format!(
                    "Component `{}` has invalid migration_target `{target}` (expected `riffty-*`)",
                    contract.component_id
                ),
            );
        }
    } else {
        push_fail(
            checks,
            1,
            "identity_packaging",
            "L1-COMPONENT-ID",
            format!(
                "Component ID `{}` violates `riffty-{{suffix}}` naming convention and declares no `migration_target`",
                contract.component_id
            ),
        );
    }

    // 4. Mandatory non-empty fields: name, version (SemVer), interfaces, capabilities, lifecycle
    if contract.name.trim().is_empty() {
        push_fail(
            checks,
            1,
            "manifest_schema",
            "L1-NAME-NONEMPTY",
            "Mandatory field `name` must not be empty",
        );
    } else {
        push_pass(
            checks,
            1,
            "manifest_schema",
            "L1-NAME-NONEMPTY",
            format!("Component name `{}` declared", contract.name),
        );
    }

    match SemVer::parse(&contract.version) {
        Ok(_) => push_pass(
            checks,
            1,
            "manifest_schema",
            "L1-VERSION-SEMVER",
            format!("Valid SemVer component version `{}`", contract.version),
        ),
        Err(err) => push_fail(
            checks,
            1,
            "manifest_schema",
            "L1-VERSION-SEMVER",
            format!("Invalid component version `{}`: {err}", contract.version),
        ),
    }

    if contract.interfaces.is_empty() {
        push_fail(
            checks,
            1,
            "interface_validation",
            "L1-INTERFACES-DECLARED",
            "Mandatory field `interfaces` must contain at least one interface",
        );
    } else {
        let invalid: Vec<&String> = contract
            .interfaces
            .iter()
            .filter(|i| !VALID_INTERFACES.contains(&i.as_str()))
            .collect();
        if invalid.is_empty() {
            push_pass(
                checks,
                1,
                "interface_validation",
                "L1-INTERFACES-DECLARED",
                format!("Valid interfaces declared: {:?}", contract.interfaces),
            );
        } else {
            push_fail(
                checks,
                1,
                "interface_validation",
                "L1-INTERFACES-DECLARED",
                format!("Unsupported interface types: {:?}", invalid),
            );
        }
    }

    if contract.capabilities.is_empty() {
        push_fail(
            checks,
            1,
            "manifest_schema",
            "L1-CAPABILITIES-DECLARED",
            "Mandatory field `capabilities` must not be empty",
        );
    } else {
        push_pass(
            checks,
            1,
            "manifest_schema",
            "L1-CAPABILITIES-DECLARED",
            format!("{} capabilities declared", contract.capabilities.len()),
        );
    }

    if VALID_LIFECYCLE_STATUSES.contains(&contract.lifecycle_status.as_str()) {
        push_pass(
            checks,
            1,
            "manifest_schema",
            "L1-LIFECYCLE-STATUS",
            format!("Valid lifecycle_status `{}`", contract.lifecycle_status),
        );
    } else {
        push_fail(
            checks,
            1,
            "manifest_schema",
            "L1-LIFECYCLE-STATUS",
            format!(
                "Invalid lifecycle_status `{}`; expected one of {:?}",
                contract.lifecycle_status, VALID_LIFECYCLE_STATUSES
            ),
        );
    }

    // 5. Conditional fields: CLI commands & exit codes when `cli` interface declared; evidence format for executable/verification components
    let has_cli = contract.interfaces.iter().any(|i| i == "cli");
    if has_cli {
        if contract.cli_commands.is_empty() {
            push_fail(
                checks,
                1,
                "interface_validation",
                "L1-CLI-COMMANDS-DECLARED",
                "Interface `cli` declared, but `cli_commands` is empty",
            );
        } else {
            push_pass(
                checks,
                1,
                "interface_validation",
                "L1-CLI-COMMANDS-DECLARED",
                format!(
                    "{} CLI command(s) declared in contract",
                    contract.cli_commands.len()
                ),
            );
        }
        if contract.exit_codes.is_empty() {
            push_fail(
                checks,
                1,
                "interface_validation",
                "L1-EXIT-CODES-DECLARED",
                "Interface `cli` declared, but `exit_codes` semantics are missing",
            );
        } else {
            push_pass(
                checks,
                1,
                "interface_validation",
                "L1-EXIT-CODES-DECLARED",
                format!(
                    "{} exit code semantics documented",
                    contract.exit_codes.len()
                ),
            );
        }
    }

    let has_api = contract.interfaces.iter().any(|i| i == "api");
    if has_api {
        if contract.api_endpoints.is_empty() {
            push_fail(
                checks,
                1,
                "interface_validation",
                "L1-API-ENDPOINTS-DECLARED",
                "Interface `api` declared, but `api_endpoints` is empty",
            );
        } else {
            push_pass(
                checks,
                1,
                "interface_validation",
                "L1-API-ENDPOINTS-DECLARED",
                format!("{} API endpoint(s) declared", contract.api_endpoints.len()),
            );
        }
    }

    let requires_evidence = contract
        .interfaces
        .iter()
        .any(|i| matches!(i.as_str(), "cli" | "service" | "plugin"));
    if requires_evidence {
        match &contract.evidence_format {
            Some(ev) if !ev.format.trim().is_empty() => push_pass(
                checks,
                1,
                "evidence",
                "L1-EVIDENCE-FORMAT",
                format!("Evidence format `{}` declared", ev.format),
            ),
            _ => push_fail(
                checks,
                1,
                "evidence",
                "L1-EVIDENCE-FORMAT",
                "Executable/service/plugin component must declare `evidence_format`",
            ),
        }
    }

    // 6. Core compatibility check
    match SemVer::parse(&req.core_version) {
        Ok(core_v) => match matches_range(&core_v, &contract.core_compatibility) {
            Ok(true) => push_pass(
                checks,
                1,
                "dependency_compatibility",
                "L1-CORE-COMPATIBILITY",
                format!(
                    "Core version `{}` satisfies `{}`",
                    req.core_version, contract.core_compatibility
                ),
            ),
            Ok(false) => {
                compatibility_findings.push(CompatibilityFinding {
                    code: "CORE_VERSION_INCOMPATIBLE".to_string(),
                    severity: "ERROR".to_string(),
                    message: format!(
                        "Current Riffty Core `{}` does not satisfy required `{}`",
                        req.core_version, contract.core_compatibility
                    ),
                });
                push_fail(
                    checks,
                    1,
                    "dependency_compatibility",
                    "L1-CORE-COMPATIBILITY",
                    format!(
                        "Core version `{}` is incompatible with `{}`",
                        req.core_version, contract.core_compatibility
                    ),
                );
            }
            Err(err) => push_fail(
                checks,
                1,
                "dependency_compatibility",
                "L1-CORE-COMPATIBILITY",
                format!(
                    "Invalid core_compatibility range `{}`: {err}",
                    contract.core_compatibility
                ),
            ),
        },
        Err(err) => push_fail(
            checks,
            1,
            "dependency_compatibility",
            "L1-CORE-COMPATIBILITY",
            format!("Invalid --core-version `{}`: {err}", req.core_version),
        ),
    }

    // 7. Dependencies & Circular / Invalid range validation
    let mut dep_ids: BTreeSet<String> = BTreeSet::new();
    let mut dep_errors: Vec<String> = Vec::new();
    for dep in &contract.dependencies {
        if dep.id.trim().is_empty() {
            dep_errors.push("dependency with empty `id`".to_string());
        } else if dep.id == contract.component_id {
            dep_errors.push(format!("circular self-dependency on `{}`", dep.id));
        }
        if dep.optional {
            dep_errors.push(format!(
                "dependency `{}` marked `optional: true` inside mandatory `dependencies` list (move to `optional_dependencies`)",
                dep.id
            ));
        }
        if let Err(err) = matches_range(&SemVer::parse("0.0.1").unwrap(), &dep.version_range) {
            dep_errors.push(format!(
                "dependency `{}` has invalid version_range `{}`: {err}",
                dep.id, dep.version_range
            ));
        }
        dep_ids.insert(dep.id.clone());
    }
    for opt in &contract.optional_dependencies {
        if dep_ids.contains(&opt.id) {
            dep_errors.push(format!(
                "optional dependency `{}` is also listed as a mandatory dependency",
                opt.id
            ));
        }
        if let Err(err) = matches_range(&SemVer::parse("0.0.1").unwrap(), &opt.version_range) {
            dep_errors.push(format!(
                "optional dependency `{}` has invalid version_range `{}`: {err}",
                opt.id, opt.version_range
            ));
        }
    }
    if dep_errors.is_empty() {
        push_pass(
            checks,
            1,
            "dependency_compatibility",
            "L1-DEPENDENCIES-VALID",
            format!(
                "{} required and {} optional dependencies validated",
                contract.dependencies.len(),
                contract.optional_dependencies.len()
            ),
        );
    } else {
        push_fail(
            checks,
            1,
            "dependency_compatibility",
            "L1-DEPENDENCIES-VALID",
            format!("Dependency contract errors: {}", dep_errors.join("; ")),
        );
    }

    // 8. Packaging & version consistency against ecosystem manifest (Cargo.toml / pom.xml / package.json)
    verify_packaging_consistency(&req.component_root, contract, checks);

    // 9. License consistency against LICENSE file
    verify_license_consistency(&req.component_root, contract, checks);

    // 10. Permissions & Secret hygiene
    verify_permissions_and_secrets(contract, raw_manifest, checks);

    // 11. Referenced files & documentation consistency
    verify_references_and_docs(&req.component_root, contract, checks, warnings);
}

fn verify_packaging_consistency(
    root: &Path,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
) {
    let Some(pkg) = &contract.packaging else {
        push_skipped(
            checks,
            1,
            "identity_packaging",
            "L1-PACKAGING-CONSISTENCY",
            "No `packaging` section declared in contract",
        );
        return;
    };

    if pkg.package_name.trim().is_empty() {
        push_fail(
            checks,
            1,
            "identity_packaging",
            "L1-PACKAGING-CONSISTENCY",
            "Packaging `package_name` must not be empty",
        );
        return;
    }

    let manifest_rel = pkg
        .manifest_file
        .as_deref()
        .unwrap_or(match pkg.ecosystem.as_str() {
            "cargo" | "rust" => "Cargo.toml",
            "maven" | "java" => "pom.xml",
            "npm" | "node" | "typescript" => "package.json",
            "python" | "pypi" => "pyproject.toml",
            _ => "",
        });

    if manifest_rel.is_empty() {
        push_pass(
            checks,
            1,
            "identity_packaging",
            "L1-PACKAGING-CONSISTENCY",
            format!(
                "Packaging metadata declared for `{}` ({})",
                pkg.package_name, pkg.ecosystem
            ),
        );
        return;
    }

    let manifest_path = root.join(manifest_rel);
    let Ok(content) = fs::read_to_string(&manifest_path) else {
        push_fail(
            checks,
            1,
            "identity_packaging",
            "L1-PACKAGING-CONSISTENCY",
            format!(
                "Declared packaging manifest `{}` does not exist",
                manifest_path.display()
            ),
        );
        return;
    };

    let mut mismatches = Vec::new();
    match pkg.ecosystem.as_str() {
        "cargo" | "rust" => match toml::from_str::<toml::Table>(&content) {
            Ok(parsed) => {
                let detected_version = parsed
                    .get("workspace")
                    .and_then(|w| w.get("package"))
                    .and_then(|p| p.get("version"))
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        parsed
                            .get("package")
                            .and_then(|p| p.get("version"))
                            .and_then(|v| v.as_str())
                    });
                if let Some(v) = detected_version
                    && v != contract.version
                {
                    mismatches.push(format!(
                        "Cargo.toml version `{v}` != contract version `{}`",
                        contract.version
                    ));
                }
                if let Some(name) = parsed
                    .get("package")
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    && name != pkg.package_name
                {
                    mismatches.push(format!(
                        "Cargo.toml package name `{name}` != contract package_name `{}`",
                        pkg.package_name
                    ));
                }
            }
            Err(err) => mismatches.push(format!("failed to parse Cargo.toml: {err}")),
        },
        "maven" | "java" => {
            if let Some(artifact) = extract_xml_top_tag(&content, "artifactId")
                && let Some(expected_art) = &pkg.artifact_id
                && &artifact != expected_art
            {
                mismatches.push(format!(
                    "pom.xml artifactId `{artifact}` != contract artifact_id `{expected_art}`"
                ));
            }
            if let Some(ver) = extract_xml_top_tag(&content, "version")
                && ver != contract.version
            {
                mismatches.push(format!(
                    "pom.xml version `{ver}` != contract version `{}`",
                    contract.version
                ));
            }
        }
        "npm" | "node" | "typescript" => {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(name) = parsed.get("name").and_then(|v| v.as_str())
                    && name != pkg.package_name
                {
                    mismatches.push(format!(
                        "package.json name `{name}` != contract package_name `{}`",
                        pkg.package_name
                    ));
                }
                if let Some(ver) = parsed.get("version").and_then(|v| v.as_str())
                    && ver != contract.version
                {
                    mismatches.push(format!(
                        "package.json version `{ver}` != contract version `{}`",
                        contract.version
                    ));
                }
            }
        }
        _ => {}
    }

    if mismatches.is_empty() {
        push_pass(
            checks,
            1,
            "identity_packaging",
            "L1-PACKAGING-CONSISTENCY",
            format!(
                "Packaging `{}` matches `{}` (v{})",
                pkg.package_name, manifest_rel, contract.version
            ),
        );
    } else {
        push_fail(
            checks,
            1,
            "identity_packaging",
            "L1-PACKAGING-CONSISTENCY",
            format!("Packaging mismatch: {}", mismatches.join("; ")),
        );
    }
}

fn verify_license_consistency(
    root: &Path,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
) {
    match &contract.license.distribution {
        crate::model::LicenseDistribution::Unknown(raw) => {
            push_fail(
                checks,
                1,
                "security_license",
                "L1-LICENSE-DISTRIBUTION",
                format!(
                    "Invalid license.distribution `{raw}`; expected one of {:?}",
                    crate::model::LicenseDistribution::VALID_VALUES
                ),
            );
        }
        crate::model::LicenseDistribution::OpenSource
            if contract.license.spdx.eq_ignore_ascii_case("PROPRIETARY") =>
        {
            push_fail(
                checks,
                1,
                "security_license",
                "L1-LICENSE-DISTRIBUTION",
                "License distribution mismatch: SPDX `PROPRIETARY` cannot declare distribution `open-source` (expected `proprietary`)",
            );
        }
        crate::model::LicenseDistribution::Proprietary
            if matches!(
                contract.license.spdx.as_str(),
                "MIT" | "Apache-2.0" | "BSD-2-Clause" | "BSD-3-Clause" | "ISC" | "0BSD"
            ) =>
        {
            push_fail(
                checks,
                1,
                "security_license",
                "L1-LICENSE-DISTRIBUTION",
                format!(
                    "License distribution mismatch: permissive SPDX `{}` cannot declare distribution `proprietary` (expected `open-source`)",
                    contract.license.spdx
                ),
            );
        }
        dist => {
            push_pass(
                checks,
                1,
                "security_license",
                "L1-LICENSE-DISTRIBUTION",
                format!(
                    "Valid license.distribution `{dist}` (consistent with SPDX `{}`)",
                    contract.license.spdx
                ),
            );
        }
    }

    let license_rel = contract
        .license
        .license_file
        .as_deref()
        .unwrap_or("LICENSE");
    let license_path = root.join(license_rel);
    let Ok(text) = fs::read_to_string(&license_path) else {
        push_fail(
            checks,
            1,
            "security_license",
            "L1-LICENSE-CONSISTENCY",
            format!(
                "Declared license file `{}` not found (declared SPDX `{}`)",
                license_path.display(),
                contract.license.spdx
            ),
        );
        return;
    };

    let upper = text.to_ascii_uppercase();
    let detected = if upper.contains("PROPRIETARY") || upper.contains("ALL RIGHTS RESERVED") {
        "PROPRIETARY"
    } else if upper.contains("APACHE LICENSE") && upper.contains("VERSION 2.0") {
        "Apache-2.0"
    } else if upper.contains("MIT LICENSE")
        || upper.contains("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE")
    {
        "MIT"
    } else {
        "UNKNOWN"
    };

    if detected.eq_ignore_ascii_case(&contract.license.spdx) {
        push_pass(
            checks,
            1,
            "security_license",
            "L1-LICENSE-CONSISTENCY",
            format!(
                "License file `{license_rel}` matches declared SPDX `{}`",
                contract.license.spdx
            ),
        );
    } else {
        push_fail(
            checks,
            1,
            "security_license",
            "L1-LICENSE-CONSISTENCY",
            format!(
                "License mismatch: contract declares `{}` ({}) but `{license_rel}` contains `{detected}` (human legal approval required)",
                contract.license.spdx, contract.license.distribution
            ),
        );
    }
}

fn verify_permissions_and_secrets(
    contract: &ComponentContract,
    raw_manifest: &str,
    checks: &mut Vec<CheckResult>,
) {
    if contract.permissions.is_empty() {
        push_fail(
            checks,
            1,
            "security_permissions",
            "L1-PERMISSIONS-DECLARED",
            "Mandatory `permissions` list is empty (must explicitly declare permissions or `[\"none\"]`)",
        );
    } else {
        let excessive: Vec<&String> = contract
            .permissions
            .iter()
            .filter(|p| FORBIDDEN_PERMISSIONS.contains(&p.as_str()))
            .collect();
        if excessive.is_empty() {
            push_pass(
                checks,
                1,
                "security_permissions",
                "L1-PERMISSIONS-DECLARED",
                format!(
                    "{} scoped permission(s) declared: {:?}",
                    contract.permissions.len(),
                    contract.permissions
                ),
            );
        } else {
            push_fail(
                checks,
                1,
                "security_permissions",
                "L1-PERMISSIONS-DECLARED",
                format!(
                    "Excessive or prohibited permissions declared: {:?}",
                    excessive
                ),
            );
        }
    }

    if let Some(secret_kind) = detect_embedded_secret(raw_manifest) {
        push_fail(
            checks,
            1,
            "security_permissions",
            "L1-MANIFEST-NO-SECRETS",
            format!("Potential embedded secret detected in contract manifest ({secret_kind})"),
        );
    } else {
        push_pass(
            checks,
            1,
            "security_permissions",
            "L1-MANIFEST-NO-SECRETS",
            "No embedded secrets detected in contract manifest",
        );
    }
}

fn verify_references_and_docs(
    root: &Path,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
    warnings: &mut Vec<String>,
) {
    let mut missing_refs = Vec::new();
    if let Some(cfg) = &contract.config_schema
        && !root.join(cfg).exists()
    {
        missing_refs.push(format!("config_schema:{cfg}"));
    }
    if let Some(io) = &contract.io_schemas {
        if let Some(inp) = &io.input
            && !root.join(inp).exists()
        {
            missing_refs.push(format!("io_schemas.input:{inp}"));
        }
        if let Some(out) = &io.output
            && !root.join(out).exists()
        {
            missing_refs.push(format!("io_schemas.output:{out}"));
        }
    }
    if let Some(docs) = &contract.docs {
        for r in &docs.references {
            if !root.join(r).exists() {
                missing_refs.push(format!("docs.references:{r}"));
            }
        }
    }

    if missing_refs.is_empty() {
        push_pass(
            checks,
            1,
            "documentation_consistency",
            "L1-REFERENCED-FILES",
            "All referenced schemas and documentation paths resolve on disk",
        );
    } else {
        push_fail(
            checks,
            1,
            "documentation_consistency",
            "L1-REFERENCED-FILES",
            format!("Missing referenced files: {}", missing_refs.join(", ")),
        );
    }

    let readme_rel = contract
        .docs
        .as_ref()
        .and_then(|d| d.readme.as_deref())
        .unwrap_or("README.md");
    let readme_path = root.join(readme_rel);
    match fs::read_to_string(&readme_path) {
        Ok(readme_text) if !readme_text.trim().is_empty() => {
            for cmd in &contract.cli_commands {
                let token = cmd.name.split_whitespace().last().unwrap_or(&cmd.name);
                if !readme_text.contains(token) {
                    warnings.push(format!(
                        "README `{readme_rel}` does not mention declared CLI command `{}`",
                        cmd.name
                    ));
                }
            }
            push_pass(
                checks,
                1,
                "documentation_consistency",
                "L1-README-EXISTS",
                format!("Documentation `{readme_rel}` present and non-empty"),
            );
        }
        _ => push_fail(
            checks,
            1,
            "documentation_consistency",
            "L1-README-EXISTS",
            format!("Documentation file `{readme_rel}` is missing or empty"),
        ),
    }
}

fn run_level_2(
    req: &ContractCheckRequest,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
    evidence_references: &mut Vec<String>,
) {
    let Some(exec_req) = &contract.execution_requirements else {
        push_skipped(
            checks,
            2,
            "build_package",
            "L2-BUILD-PACKAGE",
            "No `execution_requirements` declared for Level 2 build/artifact verification",
        );
        return;
    };

    let mut did_any = false;
    if !exec_req.artifact_paths.is_empty() {
        did_any = true;
        let mut missing = Vec::new();
        for art in &exec_req.artifact_paths {
            let full = req.component_root.join(art);
            if full.exists() {
                evidence_references.push(format!("artifact:{}", full.display()));
            } else {
                missing.push(art.clone());
            }
        }
        if missing.is_empty() {
            push_pass(
                checks,
                2,
                "build_package",
                "L2-ARTIFACTS-PRESENT",
                format!(
                    "All {} declared build artifact(s) verified on disk",
                    exec_req.artifact_paths.len()
                ),
            );
        } else {
            push_fail(
                checks,
                2,
                "build_package",
                "L2-ARTIFACTS-PRESENT",
                format!("Missing declared build artifacts: {}", missing.join(", ")),
            );
        }
    }

    if let Some(build_cmd) = &exec_req.build_check_cmd {
        did_any = true;
        let timeout_ms = contract
            .resource_requirements
            .as_ref()
            .and_then(|r| r.max_timeout_ms)
            .unwrap_or(120_000);
        match run_shell_command_with_timeout(&req.component_root, build_cmd, timeout_ms) {
            CmdOutcome::Exited { code: 0, .. } => push_pass(
                checks,
                2,
                "build_package",
                "L2-BUILD-COMMAND",
                format!("Build check command succeeded: `{build_cmd}`"),
            ),
            CmdOutcome::Exited { code, stderr, .. } => push_fail(
                checks,
                2,
                "build_package",
                "L2-BUILD-COMMAND",
                format!(
                    "Build check command failed (exit={code}): `{build_cmd}` — {}",
                    truncate_msg(&stderr, 200)
                ),
            ),
            CmdOutcome::TimedOut => push_fail(
                checks,
                2,
                "build_package",
                "L2-BUILD-COMMAND",
                format!("Build check command timed out after {timeout_ms}ms: `{build_cmd}`"),
            ),
            CmdOutcome::SpawnError(err) => push_fail(
                checks,
                2,
                "build_package",
                "L2-BUILD-COMMAND",
                format!("Failed to spawn build check command `{build_cmd}`: {err}"),
            ),
        }
    }

    if !did_any {
        push_skipped(
            checks,
            2,
            "build_package",
            "L2-BUILD-PACKAGE",
            "Neither `artifact_paths` nor `build_check_cmd` declared",
        );
    }
}

fn run_level_3(
    req: &ContractCheckRequest,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
    evidence_references: &mut Vec<String>,
) {
    let default_timeout = contract
        .cancellation_timeout
        .as_ref()
        .and_then(|c| c.default_timeout_ms)
        .unwrap_or(15_000);
    let mut executed_any = false;

    // 1. Initialization probe
    if let Some(init_cmd) = contract
        .execution_requirements
        .as_ref()
        .and_then(|e| e.init_check_cmd.as_deref())
    {
        executed_any = true;
        match run_shell_command_with_timeout(&req.component_root, init_cmd, default_timeout) {
            CmdOutcome::Exited { code: 0, .. } => push_pass(
                checks,
                3,
                "execution_lifecycle",
                "L3-RUNTIME-INIT",
                format!("Initialization check succeeded: `{init_cmd}`"),
            ),
            CmdOutcome::Exited { code, stderr, .. } => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-RUNTIME-INIT",
                format!(
                    "Runtime initialization failed (exit={code}): {}",
                    truncate_msg(&stderr, 200)
                ),
            ),
            CmdOutcome::TimedOut => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-RUNTIME-INIT",
                format!("Runtime initialization timed out after {default_timeout}ms"),
            ),
            CmdOutcome::SpawnError(err) => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-RUNTIME-INIT",
                format!("Failed to execute init probe: {err}"),
            ),
        }
    }

    // 2. Health check probe
    if let Some(hc_cmd) = contract
        .health_check
        .as_ref()
        .and_then(|h| h.command.as_deref())
    {
        executed_any = true;
        let timeout_ms = contract
            .health_check
            .as_ref()
            .and_then(|h| h.timeout_ms)
            .unwrap_or(default_timeout);
        match run_shell_command_with_timeout(&req.component_root, hc_cmd, timeout_ms) {
            CmdOutcome::Exited { code: 0, .. } => push_pass(
                checks,
                3,
                "execution_lifecycle",
                "L3-HEALTH-CHECK",
                format!("Health check succeeded: `{hc_cmd}`"),
            ),
            CmdOutcome::Exited { code, stderr, .. } => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-HEALTH-CHECK",
                format!(
                    "Health check failed (exit={code}): {}",
                    truncate_msg(&stderr, 200)
                ),
            ),
            CmdOutcome::TimedOut => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-HEALTH-CHECK",
                format!("Health check timed out after {timeout_ms}ms"),
            ),
            CmdOutcome::SpawnError(err) => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-HEALTH-CHECK",
                format!("Health check spawn error: {err}"),
            ),
        }
    }

    // 3. Cancellation probe
    if let Some(cancel_cmd) = contract
        .cancellation_timeout
        .as_ref()
        .and_then(|c| c.cancel_probe_cmd.as_deref())
    {
        executed_any = true;
        match run_shell_command_with_timeout(&req.component_root, cancel_cmd, default_timeout) {
            CmdOutcome::Exited { code: 0, .. } => push_pass(
                checks,
                3,
                "execution_lifecycle",
                "L3-CANCELLATION-PROBE",
                format!("Cancellation probe passed: `{cancel_cmd}`"),
            ),
            CmdOutcome::Exited { code, stderr, .. } => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-CANCELLATION-PROBE",
                format!(
                    "Cancellation probe failed (exit={code}): {}",
                    truncate_msg(&stderr, 200)
                ),
            ),
            CmdOutcome::TimedOut => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-CANCELLATION-PROBE",
                format!("Cancellation probe timed out after {default_timeout}ms"),
            ),
            CmdOutcome::SpawnError(err) => push_fail(
                checks,
                3,
                "execution_lifecycle",
                "L3-CANCELLATION-PROBE",
                format!("Cancellation probe spawn error: {err}"),
            ),
        }
    }

    // 4. Executable CLI command probes (command existence, exit code, output JSON schema, timeout)
    for (idx, cmd) in contract.cli_commands.iter().enumerate() {
        let check_id = format!("L3-CLI-PROBE-{}", idx + 1);
        let Some(probe_cmd) = &cmd.probe_cmd else {
            push_skipped(
                checks,
                3,
                "interface_validation",
                &check_id,
                format!("CLI command `{}` declares no `probe_cmd`", cmd.name),
            );
            continue;
        };
        executed_any = true;
        let expected_exit = cmd.expected_exit_code.unwrap_or(0);
        let timeout_ms = cmd.timeout_ms.unwrap_or(default_timeout);
        match run_shell_command_with_timeout(&req.component_root, probe_cmd, timeout_ms) {
            CmdOutcome::Exited {
                code,
                stdout,
                stderr,
            } => {
                evidence_references.push(format!("cli_probe:{}:exit={code}", cmd.name));
                if code != expected_exit {
                    push_fail(
                        checks,
                        3,
                        "interface_validation",
                        &check_id,
                        format!(
                            "CLI command `{}` exited with {code}, expected {expected_exit} (stderr: {})",
                            cmd.name,
                            truncate_msg(&stderr, 160)
                        ),
                    );
                    continue;
                }
                if cmd.expect_json {
                    match serde_json::from_str::<serde_json::Value>(&stdout) {
                        Ok(val) => {
                            let missing_keys: Vec<&String> = cmd
                                .required_json_keys
                                .iter()
                                .filter(|k| val.get(k.as_str()).is_none())
                                .collect();
                            if missing_keys.is_empty() {
                                push_pass(
                                    checks,
                                    3,
                                    "interface_validation",
                                    &check_id,
                                    format!(
                                        "CLI command `{}` exited {code} with valid JSON schema",
                                        cmd.name
                                    ),
                                );
                            } else {
                                push_fail(
                                    checks,
                                    3,
                                    "interface_validation",
                                    &check_id,
                                    format!(
                                        "CLI command `{}` JSON output missing required keys: {:?}",
                                        cmd.name, missing_keys
                                    ),
                                );
                            }
                        }
                        Err(err) => push_fail(
                            checks,
                            3,
                            "interface_validation",
                            &check_id,
                            format!(
                                "CLI command `{}` expected valid JSON output, parse failed: {err}",
                                cmd.name
                            ),
                        ),
                    }
                } else {
                    push_pass(
                        checks,
                        3,
                        "interface_validation",
                        &check_id,
                        format!(
                            "CLI command `{}` passed executable check (exit={code})",
                            cmd.name
                        ),
                    );
                }
            }
            CmdOutcome::TimedOut => push_fail(
                checks,
                3,
                "execution_lifecycle",
                &check_id,
                format!(
                    "CLI command `{}` exceeded timeout ({timeout_ms}ms) and was terminated",
                    cmd.name
                ),
            ),
            CmdOutcome::SpawnError(err) => push_fail(
                checks,
                3,
                "interface_validation",
                &check_id,
                format!("Failed to run CLI probe for `{}`: {err}", cmd.name),
            ),
        }
    }

    if !executed_any {
        push_skipped(
            checks,
            3,
            "execution_lifecycle",
            "L3-EXECUTABLE-PROBES",
            "Component declares no executable probes (`probe_cmd`, `init_check_cmd`, `health_check.command`)",
        );
    }
}

fn run_level_4(
    _req: &ContractCheckRequest,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
    compatibility_findings: &mut Vec<CompatibilityFinding>,
) {
    // 1. Core independence invariant: local/foundation components must NOT require Riffty Cloud
    let is_cloud = contract.component_id == "riffty-cloud";
    let cloud_required = contract
        .execution_requirements
        .as_ref()
        .is_some_and(|e| e.cloud_required);
    if !is_cloud && cloud_required {
        compatibility_findings.push(CompatibilityFinding {
            code: "CORE_CLOUD_COUPLING".to_string(),
            severity: "ERROR".to_string(),
            message: format!(
                "Non-cloud component `{}` declares `cloud_required: true`, violating Core independence",
                contract.component_id
            ),
        });
        push_fail(
            checks,
            4,
            "platform_integration",
            "L4-CORE-INDEPENDENCE",
            format!(
                "Component `{}` violates Layer B independence by requiring Riffty Cloud",
                contract.component_id
            ),
        );
    } else {
        push_pass(
            checks,
            4,
            "platform_integration",
            "L4-CORE-INDEPENDENCE",
            "Component respects Core-to-Cloud independence boundary",
        );
    }

    // 2. Wire contract validation
    if let Some(io) = &contract.io_schemas
        && !io.wire_contracts.is_empty()
    {
        let unknown: Vec<&String> = io
            .wire_contracts
            .iter()
            .filter(|w| !KNOWN_WIRE_CONTRACTS.contains(&w.as_str()))
            .collect();
        if unknown.is_empty() {
            push_pass(
                checks,
                4,
                "platform_integration",
                "L4-WIRE-CONTRACTS",
                format!("All wire contracts registered: {:?}", io.wire_contracts),
            );
        } else {
            push_fail(
                checks,
                4,
                "platform_integration",
                "L4-WIRE-CONTRACTS",
                format!("Unregistered wire contracts declared: {:?}", unknown),
            );
        }
    } else {
        push_skipped(
            checks,
            4,
            "platform_integration",
            "L4-WIRE-CONTRACTS",
            "Component declares no cross-process wire contracts",
        );
    }
}

fn run_level_5(
    req: &ContractCheckRequest,
    contract: &ComponentContract,
    checks: &mut Vec<CheckResult>,
    warnings: &mut Vec<String>,
    compatibility_findings: &mut Vec<CompatibilityFinding>,
    evidence_references: &mut Vec<String>,
) {
    // 1. Security posture verification
    if let Some(sec) = &contract.security_requirements {
        if sec.fail_closed {
            push_pass(
                checks,
                5,
                "security_compatibility",
                "L5-SECURITY-FAIL-CLOSED",
                "Component declares fail-closed security semantics",
            );
        } else {
            warnings.push(
                "Component does not declare `security_requirements.fail_closed: true`".to_string(),
            );
            push_pass(
                checks,
                5,
                "security_compatibility",
                "L5-SECURITY-FAIL-CLOSED",
                "Security requirements declared (fail_closed=false noted as warning)",
            );
        }
    } else {
        push_skipped(
            checks,
            5,
            "security_compatibility",
            "L5-SECURITY-FAIL-CLOSED",
            "No `security_requirements` section declared",
        );
    }

    // 2. Baseline compatibility diff (detects breaking changes)
    let Some(baseline_path) = &req.baseline_path else {
        push_skipped(
            checks,
            5,
            "security_compatibility",
            "L5-BASELINE-COMPATIBILITY",
            "No `--baseline` snapshot provided; skipping breaking-change diff",
        );
        return;
    };

    let raw_base = match fs::read_to_string(baseline_path) {
        Ok(s) => s,
        Err(err) => {
            push_fail(
                checks,
                5,
                "security_compatibility",
                "L5-BASELINE-COMPATIBILITY",
                format!(
                    "Failed to read baseline file `{}`: {err}",
                    baseline_path.display()
                ),
            );
            return;
        }
    };
    evidence_references.push(format!("baseline:{}", baseline_path.display()));

    let baseline_contract: ComponentContract = if let Ok(snap) =
        serde_json::from_str::<ContractBaselineSnapshot>(&raw_base)
    {
        snap.contract
    } else if let Ok(c) = serde_json::from_str::<ComponentContract>(&raw_base) {
        c
    } else {
        push_fail(
            checks,
            5,
            "security_compatibility",
            "L5-BASELINE-COMPATIBILITY",
            format!(
                "Baseline file `{}` is neither a valid ContractBaselineSnapshot nor ComponentContract",
                baseline_path.display()
            ),
        );
        return;
    };

    let mut breaking = Vec::new();

    // Removed capabilities
    let curr_caps: BTreeSet<&str> = contract.capabilities.iter().map(String::as_str).collect();
    for old_cap in &baseline_contract.capabilities {
        if !curr_caps.contains(old_cap.as_str()) {
            breaking.push(format!("removed capability `{old_cap}`"));
        }
    }

    // Removed interfaces
    let curr_ifaces: BTreeSet<&str> = contract.interfaces.iter().map(String::as_str).collect();
    for old_iface in &baseline_contract.interfaces {
        if !curr_ifaces.contains(old_iface.as_str()) {
            breaking.push(format!("removed interface `{old_iface}`"));
        }
    }

    // Removed CLI commands or altered expected exit codes
    let curr_cmds: BTreeMap<&str, Option<i32>> = contract
        .cli_commands
        .iter()
        .map(|c| (c.name.as_str(), c.expected_exit_code))
        .collect();
    for old_cmd in &baseline_contract.cli_commands {
        match curr_cmds.get(old_cmd.name.as_str()) {
            None => breaking.push(format!("removed CLI command `{}`", old_cmd.name)),
            Some(curr_exit) if *curr_exit != old_cmd.expected_exit_code => breaking.push(format!(
                "changed expected_exit_code for CLI command `{}` ({:?} -> {:?})",
                old_cmd.name, old_cmd.expected_exit_code, curr_exit
            )),
            _ => {}
        }
    }

    // Expanded permissions (security escalation!)
    let old_perms: BTreeSet<&str> = baseline_contract
        .permissions
        .iter()
        .map(String::as_str)
        .collect();
    for new_perm in &contract.permissions {
        if !old_perms.contains(new_perm.as_str()) {
            breaking.push(format!(
                "added new permission `{new_perm}` (requires explicit security review)"
            ));
        }
    }

    // License change (human approval gate!)
    if contract.license.spdx != baseline_contract.license.spdx {
        breaking.push(format!(
            "license changed from `{}` to `{}` (requires explicit human approval)",
            baseline_contract.license.spdx, contract.license.spdx
        ));
    }

    // Package identity change
    if let (Some(old_pkg), Some(curr_pkg)) = (&baseline_contract.packaging, &contract.packaging)
        && old_pkg.package_name != curr_pkg.package_name
    {
        breaking.push(format!(
            "package_name changed from `{}` to `{}`",
            old_pkg.package_name, curr_pkg.package_name
        ));
    }

    if breaking.is_empty() {
        push_pass(
            checks,
            5,
            "security_compatibility",
            "L5-BASELINE-COMPATIBILITY",
            "No breaking contract, interface, permission, or license regressions against baseline",
        );
    } else {
        for item in &breaking {
            compatibility_findings.push(CompatibilityFinding {
                code: "BREAKING_CHANGE".to_string(),
                severity: "ERROR".to_string(),
                message: item.clone(),
            });
        }
        push_fail(
            checks,
            5,
            "security_compatibility",
            "L5-BASELINE-COMPATIBILITY",
            format!(
                "Breaking changes detected vs baseline: {}",
                breaking.join("; ")
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_report(
    component_id: String,
    component_version: String,
    contract_version: String,
    requested_level: u8,
    tool_version: String,
    timestamp_utc: String,
    baseline_reference: Option<String>,
    checks: Vec<CheckResult>,
    warnings: Vec<String>,
    compatibility_findings: Vec<CompatibilityFinding>,
    evidence_references: Vec<String>,
    strict_levels: bool,
    blocked: bool,
) -> ContractCheckReport {
    let mut level_summaries = Vec::new();
    let mut level_reached = 0u8;

    for lvl in 1..=requested_level {
        let lvl_checks: Vec<&CheckResult> = checks.iter().filter(|c| c.level == lvl).collect();
        let passed = lvl_checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count();
        let failed = lvl_checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count();
        let skipped = lvl_checks
            .iter()
            .filter(|c| c.status == CheckStatus::Skipped)
            .count();

        let lvl_verdict = if blocked && lvl == 1 {
            ContractVerdict::Blocked
        } else if failed > 0 {
            ContractVerdict::Fail
        } else if (passed == 0 && skipped > 0) || (strict_levels && skipped > 0) {
            ContractVerdict::Incomplete
        } else {
            ContractVerdict::Pass
        };

        if lvl_verdict == ContractVerdict::Pass && level_reached + 1 == lvl {
            level_reached = lvl;
        }

        level_summaries.push(LevelSummary {
            level: lvl,
            name: level_name(lvl).to_string(),
            verdict: lvl_verdict,
            passed,
            failed,
            skipped,
        });
    }

    let checks_passed = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();
    let checks_failed = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let checks_skipped = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Skipped)
        .count();
    let checks_executed = checks_passed + checks_failed;

    let overall_verdict = if blocked {
        ContractVerdict::Blocked
    } else if checks_failed > 0 {
        ContractVerdict::Fail
    } else if level_summaries
        .iter()
        .any(|s| s.verdict == ContractVerdict::Incomplete)
    {
        ContractVerdict::Incomplete
    } else {
        ContractVerdict::Pass
    };

    // Deterministic SHA-256 independent of timestamps and machine paths
    let mut digest_payload = String::new();
    digest_payload.push_str(&format!(
        "{component_id}|{component_version}|{contract_version}|{requested_level}|{:?}\n",
        overall_verdict
    ));
    for chk in &checks {
        digest_payload.push_str(&format!(
            "{}|L{}|{:?}\n",
            chk.check_id, chk.level, chk.status
        ));
    }
    let deterministic_sha256 = sha256_hex(digest_payload.as_bytes());

    ContractCheckReport {
        component_id,
        component_version,
        contract_version,
        verification_level_requested: requested_level,
        verification_level_reached: level_reached,
        tool_version,
        timestamp_utc,
        baseline_reference,
        verdict: overall_verdict,
        deterministic_sha256,
        checks_executed,
        checks_passed,
        checks_failed,
        checks_skipped,
        level_summaries,
        checks,
        warnings,
        compatibility_findings,
        evidence_references,
    }
}

pub fn format_text_report(report: &ContractCheckReport) -> String {
    let mut out = String::new();
    out.push_str("========================================================================\n");
    out.push_str(&format!(
        "Riffty Contract Check — {} v{} ({})\n",
        report.component_id, report.component_version, report.contract_version
    ));
    out.push_str("========================================================================\n");
    out.push_str(&format!(
        "Verdict           : {:?} (exit code {})\n",
        report.verdict,
        report.verdict.exit_code()
    ));
    out.push_str(&format!(
        "Level Reached     : L{} / L{} requested\n",
        report.verification_level_reached, report.verification_level_requested
    ));
    out.push_str(&format!(
        "Checks            : {} passed, {} failed, {} skipped ({} executed)\n",
        report.checks_passed, report.checks_failed, report.checks_skipped, report.checks_executed
    ));
    out.push_str(&format!(
        "Deterministic SHA : {}\n",
        report.deterministic_sha256
    ));
    out.push_str(&format!(
        "Tool Version      : riffty {}\n",
        report.tool_version
    ));
    if let Some(base) = &report.baseline_reference {
        out.push_str(&format!("Baseline          : {base}\n"));
    }
    out.push('\n');

    out.push_str("Level Breakdown:\n");
    for s in &report.level_summaries {
        out.push_str(&format!(
            "  L{} {:<28} -> {:?} (pass={}, fail={}, skip={})\n",
            s.level, s.name, s.verdict, s.passed, s.failed, s.skipped
        ));
    }
    out.push('\n');

    out.push_str("Checks:\n");
    for c in &report.checks {
        let badge = match c.status {
            CheckStatus::Pass => "PASS",
            CheckStatus::Fail => "FAIL",
            CheckStatus::Skipped => "SKIP",
        };
        out.push_str(&format!(
            "  [{badge}] [L{}] {}: {}\n",
            c.level, c.check_id, c.message
        ));
        if let Some(reason) = &c.skip_reason {
            out.push_str(&format!("         reason: {reason}\n"));
        }
    }

    if !report.warnings.is_empty() {
        out.push_str("\nWarnings:\n");
        for w in &report.warnings {
            out.push_str(&format!("  - {w}\n"));
        }
    }
    if !report.compatibility_findings.is_empty() {
        out.push_str("\nCompatibility Findings:\n");
        for f in &report.compatibility_findings {
            out.push_str(&format!("  - [{}] {}: {}\n", f.severity, f.code, f.message));
        }
    }
    out
}

fn level_name(level: u8) -> &'static str {
    match level {
        1 => "Static Contract Check",
        2 => "Build and Package Check",
        3 => "Executable Contract Check",
        4 => "Platform Integration Check",
        5 => "Security and Compatibility",
        _ => "Unknown",
    }
}

fn resolve_manifest_path(root: &Path, override_path: Option<&Path>) -> PathBuf {
    match override_path {
        Some(p) if p.is_absolute() => p.to_path_buf(),
        Some(p) => root.join(p),
        None => root.join(DEFAULT_CONTRACT_FILENAME),
    }
}

fn push_pass(
    checks: &mut Vec<CheckResult>,
    level: u8,
    dimension: &str,
    id: &str,
    message: impl Into<String>,
) {
    checks.push(CheckResult {
        check_id: id.to_string(),
        level,
        dimension: dimension.to_string(),
        status: CheckStatus::Pass,
        message: message.into(),
        skip_reason: None,
    });
}

fn push_fail(
    checks: &mut Vec<CheckResult>,
    level: u8,
    dimension: &str,
    id: &str,
    message: impl Into<String>,
) {
    checks.push(CheckResult {
        check_id: id.to_string(),
        level,
        dimension: dimension.to_string(),
        status: CheckStatus::Fail,
        message: message.into(),
        skip_reason: None,
    });
}

fn push_skipped(
    checks: &mut Vec<CheckResult>,
    level: u8,
    dimension: &str,
    id: &str,
    reason: impl Into<String>,
) {
    let reason_str = reason.into();
    checks.push(CheckResult {
        check_id: id.to_string(),
        level,
        dimension: dimension.to_string(),
        status: CheckStatus::Skipped,
        message: "Check skipped".to_string(),
        skip_reason: Some(reason_str),
    });
}

enum CmdOutcome {
    Exited {
        code: i32,
        stdout: String,
        stderr: String,
    },
    TimedOut,
    SpawnError(String),
}

fn run_shell_command_with_timeout(cwd: &Path, cmd_str: &str, timeout_ms: u64) -> CmdOutcome {
    let mut child = match Command::new("sh")
        .arg("-c")
        .arg(cmd_str)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return CmdOutcome::SpawnError(e.to_string()),
    };

    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(50));
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => {
                return match child.wait_with_output() {
                    Ok(out) => CmdOutcome::Exited {
                        code: out.status.code().unwrap_or(-1),
                        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                    },
                    Err(e) => CmdOutcome::SpawnError(e.to_string()),
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return CmdOutcome::TimedOut;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return CmdOutcome::SpawnError(e.to_string()),
        }
    }
}

fn detect_embedded_secret(raw: &str) -> Option<&'static str> {
    if raw.contains("BEGIN PRIVATE KEY") || raw.contains("BEGIN RSA PRIVATE KEY") {
        return Some("PEM private key");
    }
    if raw.contains("AKIA") && raw.bytes().filter(|b| b.is_ascii_alphanumeric()).count() > 20 {
        // Check for AWS access key pattern AKIA + 16 uppercase alnum
        for token in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
            if token.starts_with("AKIA") && token.len() == 20 {
                return Some("AWS Access Key ID");
            }
        }
    }
    if raw.contains("ghp_") || raw.contains("github_pat_") {
        return Some("GitHub Personal Access Token");
    }
    if raw.contains("sk-live-") || raw.contains("sk-ant-") || raw.contains("sk-proj-") {
        return Some("API secret key");
    }
    None
}

fn extract_xml_top_tag(xml: &str, tag: &str) -> Option<String> {
    // Strip <parent>...</parent> and <dependencies>...</dependencies> blocks to read project-level coordinates
    let stripped = strip_xml_block(xml, "parent");
    let stripped = strip_xml_block(&stripped, "dependencies");
    let stripped = strip_xml_block(&stripped, "build");
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = stripped.find(&open)? + open.len();
    let end = stripped[start..].find(&close)? + start;
    Some(stripped[start..end].trim().to_string())
}

fn strip_xml_block(xml: &str, tag: &str) -> String {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut current = xml.to_string();
    while let (Some(s), Some(e)) = (current.find(&open), current.find(&close)) {
        if e > s {
            current.replace_range(s..(e + close.len()), "");
        } else {
            break;
        }
    }
    current
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn truncate_msg(s: &str, max_len: usize) -> String {
    let single = s.trim().replace('\n', " ");
    if single.len() <= max_len {
        single
    } else {
        format!("{}...", &single[..max_len])
    }
}
