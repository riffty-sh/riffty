//! Positive and negative deterministic fixtures for `riffty contract check` (Section 5.8).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use riffty_contract::{
    CheckStatus, ContractCheckRequest, ContractVerdict, capture_baseline_snapshot,
    run_contract_check,
};
use serde_json::{Value, json};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_fixture_dir(name: &str) -> PathBuf {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "riffty_contract_fixture_{}_{}_{}",
        name,
        std::process::id(),
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp fixture dir");
    dir
}

fn write_base_files(dir: &Path) {
    fs::write(
        dir.join("README.md"),
        "# riffty-sample\n\nCommands: `hello`.\n",
    )
    .expect("write README");
    fs::write(
        dir.join("LICENSE"),
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a copy...\n",
    )
    .expect("write LICENSE");
    fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"riffty-sample\"\nversion = \"1.2.3\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(dir.join("artifact.bin"), b"ok").expect("write artifact");
}

fn valid_contract_json() -> Value {
    json!({
        "component_id": "riffty-sample",
        "name": "Riffty Sample Component",
        "version": "1.2.3",
        "contract_version": "riffty-contract/v1",
        "core_compatibility": ">=0.4.0, <1.0.0",
        "interfaces": ["cli"],
        "capabilities": ["deterministic.sample"],
        "dependencies": [
            { "id": "riffty-core", "version_range": ">=0.4.0", "optional": false }
        ],
        "optional_dependencies": [
            { "id": "riffty-cloud", "version_range": ">=0.1.0" }
        ],
        "runtime": { "language": "rust", "min_version": "1.85" },
        "io_schemas": {
            "wire_contracts": ["riffty-contract/v1"]
        },
        "cli_commands": [
            {
                "name": "hello",
                "probe_cmd": "printf '{\"status\":\"ok\",\"count\":1}'",
                "expected_exit_code": 0,
                "expect_json": true,
                "required_json_keys": ["status", "count"],
                "timeout_ms": 2000
            }
        ],
        "exit_codes": { "0": "success", "1": "contract_violation" },
        "execution_requirements": {
            "standalone": true,
            "network_required": false,
            "cloud_required": false,
            "build_check_cmd": "true",
            "init_check_cmd": "true",
            "artifact_paths": ["artifact.bin"]
        },
        "security_requirements": {
            "fail_closed": true,
            "trust_boundaries": ["local-fs"],
            "secret_free_manifests": true,
            "authz_enforced": false
        },
        "permissions": ["fs:read"],
        "health_check": { "command": "true", "timeout_ms": 2000 },
        "cancellation_timeout": {
            "supports_sigterm": true,
            "default_timeout_ms": 2000,
            "cancel_probe_cmd": "true"
        },
        "idempotency": { "guaranteed": true },
        "evidence_format": { "format": "json-sha256", "sha256_attested": true },
        "license": { "spdx": "MIT", "distribution": "open-source", "license_file": "LICENSE" },
        "packaging": {
            "ecosystem": "cargo",
            "package_name": "riffty-sample",
            "manifest_file": "Cargo.toml"
        },
        "lifecycle_status": "active",
        "docs": { "readme": "README.md" }
    })
}

fn write_contract(dir: &Path, val: &Value) {
    fs::write(
        dir.join("riffty.contract.json"),
        serde_json::to_string_pretty(val).expect("serialize"),
    )
    .expect("write contract");
}

#[test]
fn fixture_01_valid_component_passes_all_5_levels_and_is_deterministic() {
    let dir = temp_fixture_dir("valid");
    write_base_files(&dir);
    write_contract(&dir, &valid_contract_json());

    let snap = capture_baseline_snapshot(&dir, None).expect("capture snapshot");
    let snap_path = dir.join("baseline.snapshot.json");
    fs::write(&snap_path, serde_json::to_string_pretty(&snap).unwrap()).unwrap();

    let req = ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 5,
        core_version: "0.4.2".to_string(),
        baseline_path: Some(snap_path),
        strict_levels: true,
        ..Default::default()
    };

    let r1 = run_contract_check(&req);
    let r2 = run_contract_check(&req);

    assert_eq!(r1.verdict, ContractVerdict::Pass);
    assert_eq!(r1.verification_level_reached, 5);
    assert_eq!(r1.checks_failed, 0);
    assert_eq!(r1.checks_skipped, 0);
    assert_eq!(r1.deterministic_sha256, r2.deterministic_sha256);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_02_missing_mandatory_field_fails() {
    let dir = temp_fixture_dir("missing_field");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c.as_object_mut().unwrap().remove("component_id");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-SCHEMA-PARSE" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_03_invalid_schema_json_fails() {
    let dir = temp_fixture_dir("invalid_schema");
    write_base_files(&dir);
    fs::write(dir.join("riffty.contract.json"), "{ invalid json").unwrap();

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_04_unsupported_contract_version_fails() {
    let dir = temp_fixture_dir("bad_version");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["contract_version"] = json!("riffty-contract/v99");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-CONTRACT-VERSION" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_05_invalid_circular_dependency_fails() {
    let dir = temp_fixture_dir("invalid_dep");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["dependencies"] = json!([
        { "id": "riffty-sample", "version_range": ">=1.0.0", "optional": false }
    ]);
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-DEPENDENCIES-VALID" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_06_incompatible_core_version_fails() {
    let dir = temp_fixture_dir("incompatible_core");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["core_compatibility"] = json!(">=2.0.0");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        core_version: "0.4.2".to_string(),
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-CORE-COMPATIBILITY" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_07_missing_declared_cli_command_fails() {
    let dir = temp_fixture_dir("missing_cli_cmd");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["cli_commands"] = json!([
        {
            "name": "nonexistent-subcmd",
            "probe_cmd": "riffty_definitely_missing_binary_xyz_123 --help",
            "expected_exit_code": 0
        }
    ]);
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 3,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L3-CLI-PROBE-1" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_08_incorrect_exit_code_behavior_fails() {
    let dir = temp_fixture_dir("wrong_exit");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["cli_commands"] = json!([
        {
            "name": "hello",
            "probe_cmd": "exit 7",
            "expected_exit_code": 0
        }
    ]);
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 3,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L3-CLI-PROBE-1" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_09_invalid_output_schema_fails() {
    let dir = temp_fixture_dir("invalid_out_schema");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["cli_commands"] = json!([
        {
            "name": "hello",
            "probe_cmd": "printf '{\"status\":\"ok\"}'",
            "expected_exit_code": 0,
            "expect_json": true,
            "required_json_keys": ["status", "missing_required_key"]
        }
    ]);
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 3,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L3-CLI-PROBE-1" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_10_breaking_interface_change_against_baseline_fails() {
    let dir = temp_fixture_dir("breaking_baseline");
    write_base_files(&dir);
    let base = valid_contract_json();
    write_contract(&dir, &base);
    let snap = capture_baseline_snapshot(&dir, None).unwrap();
    let snap_path = dir.join("baseline.json");
    fs::write(&snap_path, serde_json::to_string_pretty(&snap).unwrap()).unwrap();

    // Remove capability and add escalated permission
    let mut updated = base;
    updated["capabilities"] = json!(["deterministic.different"]);
    updated["permissions"] = json!(["fs:read", "network:egress"]);
    write_contract(&dir, &updated);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 5,
        baseline_path: Some(snap_path),
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L5-BASELINE-COMPATIBILITY" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_11_undeclared_or_excessive_permission_fails() {
    let dir = temp_fixture_dir("bad_perm");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["permissions"] = json!(["fs:read", "self:approve"]);
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-PERMISSIONS-DECLARED" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_12_missing_required_evidence_format_fails() {
    let dir = temp_fixture_dir("missing_evidence");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c.as_object_mut().unwrap().remove("evidence_format");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-EVIDENCE-FORMAT" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_13_invalid_package_identity_fails() {
    let dir = temp_fixture_dir("invalid_pkg");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["packaging"]["package_name"] = json!("wrong-package-name");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-PACKAGING-CONSISTENCY" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_14_runtime_initialization_failure_fails() {
    let dir = temp_fixture_dir("init_fail");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["execution_requirements"]["init_check_cmd"] = json!("exit 42");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 3,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L3-RUNTIME-INIT" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_15_timeout_enforced_and_fails() {
    let dir = temp_fixture_dir("timeout");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["cli_commands"] = json!([
        {
            "name": "slow",
            "probe_cmd": "sleep 5",
            "expected_exit_code": 0,
            "timeout_ms": 150
        }
    ]);
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 3,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(r.checks.iter().any(|k| {
        k.check_id == "L3-CLI-PROBE-1"
            && k.status == CheckStatus::Fail
            && k.message.contains("timeout")
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_16_cancellation_probe_failure_fails() {
    let dir = temp_fixture_dir("cancel_fail");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["cancellation_timeout"]["cancel_probe_cmd"] = json!("exit 9");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 3,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L3-CANCELLATION-PROBE" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_17_license_mismatch_and_embedded_secret_fail_closed() {
    let dir = temp_fixture_dir("license_secret");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["license"]["spdx"] = json!("PROPRIETARY");
    c["name"] = json!("Riffty ghp_1234567890abcdef1234567890abcdef1234");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-LICENSE-CONSISTENCY" && k.status == CheckStatus::Fail)
    );
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-MANIFEST-NO-SECRETS" && k.status == CheckStatus::Fail)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_18_invalid_license_distribution_fails_l1_without_aborting_parse() {
    let dir = temp_fixture_dir("invalid_license_distribution");
    write_base_files(&dir);
    let mut c = valid_contract_json();
    c["license"]["distribution"] = json!("closed-source-commercial");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Fail);
    assert!(r.checks.iter().any(|k| {
        k.check_id == "L1-LICENSE-DISTRIBUTION"
            && k.status == CheckStatus::Fail
            && k.message.contains("closed-source-commercial")
    }));
    // Other L1 checks still ran (parsing did not abort early)
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-LICENSE-CONSISTENCY" && k.status == CheckStatus::Pass)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_19_proprietary_spdx_with_proprietary_distribution_passes_l1() {
    let dir = temp_fixture_dir("proprietary_valid");
    write_base_files(&dir);
    fs::write(
        dir.join("LICENSE"),
        "PROPRIETARY SOFTWARE LICENSE\nAll Rights Reserved.\n",
    )
    .expect("write proprietary LICENSE");
    let mut c = valid_contract_json();
    c["license"]["spdx"] = json!("PROPRIETARY");
    c["license"]["distribution"] = json!("proprietary");
    write_contract(&dir, &c);

    let r = run_contract_check(&ContractCheckRequest {
        component_root: dir.clone(),
        max_level: 1,
        ..Default::default()
    });
    assert_eq!(r.verdict, ContractVerdict::Pass);
    assert!(
        r.checks
            .iter()
            .any(|k| k.check_id == "L1-LICENSE-DISTRIBUTION" && k.status == CheckStatus::Pass)
    );
    let _ = fs::remove_dir_all(&dir);
}
