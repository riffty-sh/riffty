use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "riffty_cli_q02_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_efficiency_aggregate_verified_only_zeroes_inconclusive_cells() {
    let bin = env!("CARGO_BIN_EXE_riffty");
    let root = make_temp_dir("eff_agg");
    let cells_path = root.join("cells.json");

    let cells = serde_json::json!({
        "cells": [
            {
                "cell_id": "svc-checkout",
                "verdict": "VERIFIED_IMPROVED",
                "classification": "ACTIONABLE_IMPROVEMENT",
                "monthly_savings": 850.0,
                "delta_pct": -14.2
            },
            {
                "cell_id": "svc-search-noisy",
                "verdict": "INCONCLUSIVE",
                "classification": "INCONCLUSIVE_NOISE",
                "monthly_savings": 320.0,
                "delta_pct": -3.1
            },
            {
                "cell_id": "svc-profile-jitter",
                "verdict": "PASS",
                "classification": "SUB_THRESHOLD_JITTER",
                "monthly_savings": 45.0,
                "delta_pct": -0.7
            }
        ]
    });
    std::fs::write(&cells_path, serde_json::to_string_pretty(&cells).unwrap()).unwrap();

    // JSON output with --verified-only
    let out_json = Command::new(bin)
        .args([
            "efficiency",
            "aggregate",
            "--input",
            cells_path.to_str().unwrap(),
            "--verified-only",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "efficiency aggregate json failed: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(parsed["verified_only"], true);
    assert_eq!(parsed["total_cells"], 3);
    assert_eq!(parsed["verified_cells"], 1);
    assert_eq!(parsed["zeroed_inconclusive_cells"], 2);
    assert!((parsed["raw_monthly_savings_total"].as_f64().unwrap() - 1215.0).abs() < 1e-6);
    assert!((parsed["verified_monthly_savings_total"].as_f64().unwrap() - 850.0).abs() < 1e-6);
    assert!((parsed["effective_monthly_savings_total"].as_f64().unwrap() - 850.0).abs() < 1e-6);
    assert_eq!(parsed["cells"][1]["effective_monthly_savings"], 0.0);
    assert_eq!(parsed["cells"][2]["effective_monthly_savings"], 0.0);

    // Text output reports both raw and verified-only totals clearly
    let out_text = Command::new(bin)
        .args([
            "efficiency",
            "aggregate",
            "--input",
            cells_path.to_str().unwrap(),
            "--verified-only",
            "--format",
            "text",
        ])
        .output()
        .unwrap();
    assert!(out_text.status.success());
    let stdout = String::from_utf8_lossy(&out_text.stdout);
    assert!(stdout.contains("Raw Total:"));
    assert!(stdout.contains("$1215.00/mo"));
    assert!(stdout.contains("Verified-Only Total:"));
    assert!(stdout.contains("$850.00/mo"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cli_efficiency_analyze_verified_only_zeroes_inconclusive_verdict() {
    let bin = env!("CARGO_BIN_EXE_riffty");
    let root = make_temp_dir("eff_analyze");
    let base_path = root.join("baseline.json");
    let opt_path = root.join("optimized.json");

    std::fs::write(
        &base_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "rps": 2000.0,
            "p99_ms": 12.0,
            "cpu_us_per_req": 500.0
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &opt_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "rps": 2000.0,
            "p99_ms": 11.5,
            "cpu_us_per_req": 420.0
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(bin)
        .args([
            "efficiency",
            "analyze",
            "--baseline",
            base_path.to_str().unwrap(),
            "--optimized",
            opt_path.to_str().unwrap(),
            "--verified-only",
            "--ab-verdict",
            "INCONCLUSIVE",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "efficiency analyze failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["verified_only"], true);
    assert_eq!(report["statistical_verdict"], "INCONCLUSIVE");
    assert!(report["raw_monthly_savings"].as_f64().unwrap() > 0.0);
    assert_eq!(report["verified_monthly_savings"], 0.0);
    assert_eq!(report["estimated_monthly_savings"], 0.0);
    assert_eq!(report["estimated_annual_savings"], 0.0);

    let _ = std::fs::remove_dir_all(&root);
}
