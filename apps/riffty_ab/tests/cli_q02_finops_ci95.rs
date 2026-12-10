use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "riffty_ab_q02_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_compare_metrics_exports_ci95_p_value_and_classification_json() {
    let ab_bin = env!("CARGO_BIN_EXE_riffty-ab");
    let root = make_temp_dir("compare_ci95");
    let input_path = root.join("metrics.json");
    let out_json = root.join("report.json");

    let payload = serde_json::json!({
        "case_id": "q02-cli-compare-metrics",
        "execution_order": ["AB", "BA", "AB", "BA", "AB"],
        "window_secs": 30,
        "warmup_secs": 5,
        "metrics": [
            {
                "name": "latency_ms",
                "unit": "ms",
                "higher_is_better": false,
                "samples_a": [100.0, 100.5, 99.5, 100.2, 99.8],
                "samples_b": [80.0, 80.5, 79.5, 80.2, 79.8]
            },
            {
                "name": "cpu_us",
                "unit": "us",
                "higher_is_better": false,
                "samples_a": [500.0, 501.0, 499.0, 500.5, 499.5],
                "samples_b": [496.0, 497.0, 495.0, 496.5, 495.5]
            }
        ]
    });
    std::fs::write(&input_path, serde_json::to_string_pretty(&payload).unwrap()).unwrap();

    let out = Command::new(ab_bin)
        .args([
            "compare-metrics",
            "--input",
            input_path.to_str().unwrap(),
            "--out-json",
            out_json.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "compare-metrics failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    let lat = &report["metrics"][0];
    let lat_low = lat["ci95_low"].as_f64().expect("ci95_low must be f64");
    let lat_high = lat["ci95_high"].as_f64().expect("ci95_high must be f64");
    let lat_p = lat["p_value"].as_f64().expect("p_value must be f64");
    assert!(lat_low.is_finite() && lat_high.is_finite() && lat_p.is_finite());
    assert!(lat_low <= lat_high && lat_high < 0.0);
    assert!((0.0..0.001).contains(&lat_p));
    assert_eq!(lat["classification"], "ACTIONABLE_IMPROVEMENT");
    assert_eq!(
        lat["comparison"]["classification"],
        "ACTIONABLE_IMPROVEMENT"
    );

    let cpu = &report["metrics"][1];
    assert!(cpu["ci95_low"].as_f64().unwrap().is_finite());
    assert!(cpu["ci95_high"].as_f64().unwrap().is_finite());
    assert!((0.0..=1.0).contains(&cpu["p_value"].as_f64().unwrap()));
    assert_eq!(cpu["classification"], "SUB_THRESHOLD_JITTER");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn cli_head_to_head_compares_candidates_under_shared_baseline() {
    let ab_bin = env!("CARGO_BIN_EXE_riffty-ab");
    let root = make_temp_dir("h2h_cli");
    let base_path = root.join("baseline.json");
    let riffty_path = root.join("cand_riffty.json");
    let alone_path = root.join("cand_alone.json");
    let out_json = root.join("h2h_report.json");
    let out_md = root.join("H2H_REPORT.md");

    // PythonPytestReport-compatible flat numeric arrays
    std::fs::write(
        &base_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "mode": "in_process",
            "latency_ms": [200.0, 201.0, 199.0, 200.5, 199.5],
            "cpu_us": [10000.0, 10050.0, 9950.0, 10020.0, 9980.0]
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &alone_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "mode": "in_process",
            "latency_ms": [180.0, 181.0, 179.0, 180.5, 179.5],
            "cpu_us": [9500.0, 9520.0, 9480.0, 9510.0, 9490.0]
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::write(
        &riffty_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "mode": "in_process",
            "latency_ms": [150.0, 151.4, 148.7, 150.8, 149.1],
            "cpu_us": [9450.0, 9475.0, 9425.0, 9462.0, 9438.0]
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(ab_bin)
        .args([
            "head-to-head",
            "--baseline",
            base_path.to_str().unwrap(),
            "--cand-riffty",
            riffty_path.to_str().unwrap(),
            "--cand-alone",
            alone_path.to_str().unwrap(),
            "--case-id",
            "q02-h2h-shared-base",
            "--primary-metric",
            "latency_ms",
            "--out-json",
            out_json.to_str().unwrap(),
            "--out-md",
            out_md.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "head-to-head failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert_eq!(report["overall_verdict"], "PASS");
    assert_eq!(report["overall_classification"], "ACTIONABLE_IMPROVEMENT");
    assert_eq!(report["overall_winner"], "cand_riffty");

    let metrics = report["metrics"].as_array().unwrap();
    let cpu = metrics
        .iter()
        .find(|m| m["metric_name"] == "cpu_us")
        .unwrap();
    assert_eq!(cpu["classification"], "SUB_THRESHOLD_JITTER");
    assert_eq!(cpu["verdict"], "INCONCLUSIVE");

    let lat = metrics
        .iter()
        .find(|m| m["metric_name"] == "latency_ms")
        .unwrap();
    assert_eq!(lat["classification"], "ACTIONABLE_IMPROVEMENT");
    assert_eq!(lat["verdict"], "PASS");
    assert!(lat["ci95_low"].as_f64().unwrap() < lat["ci95_high"].as_f64().unwrap());
    assert!(lat["ci95_high"].as_f64().unwrap() < 0.0);
    assert!(lat["p_value"].as_f64().unwrap() < 0.001);
    assert!((lat["baseline_normalized_net_delta_pct"].as_f64().unwrap() - (-15.0)).abs() < 1e-6);

    let md = std::fs::read_to_string(&out_md).unwrap();
    assert!(md.contains("q02-h2h-shared-base"));
    assert!(md.contains("ACTIONABLE_IMPROVEMENT"));
    assert!(md.contains("SUB_THRESHOLD_JITTER"));

    let _ = std::fs::remove_dir_all(&root);
}
