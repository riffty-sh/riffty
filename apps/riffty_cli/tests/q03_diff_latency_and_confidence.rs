use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn make_temp_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "riffty_cli_q03_{prefix}_{}_{}",
        std::process::id(),
        nanos
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn q03_diff_latency_regression_budget_and_f821_on_large_python_file() {
    let bin = env!("CARGO_BIN_EXE_riffty");
    let repo = make_temp_dir("diff_budget");

    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["config", "user.email", "ci@riffty.sh"]);
    run_git(&repo, &["config", "user.name", "Riffty CI"]);

    // Synthesize a large class-heavy Python module (>= 5,400 lines, 180 methods) modeled on
    // `xarray/core/dataarray.py` to guard against O(F * L) regressions in `bug_hunt_py` and
    // duplicate `TyOracleAdapter::index_workspace` calls in `--diff` mode.
    let mut src = String::with_capacity(200_000);
    src.push_str("class BigArray:\n");
    for i in 0..180 {
        src.push_str(&format!("    def method_{i}(self, x, y=1):\n"));
        for j in 0..28 {
            src.push_str(&format!("        v_{j} = x + y + {j}\n"));
        }
        src.push_str("        return v_27\n\n");
    }
    assert!(
        src.lines().count() >= 5_400,
        "synthetic fixture must be >= 5,400 lines"
    );

    let target = repo.join("big_array.py");
    std::fs::write(&target, &src).unwrap();
    run_git(&repo, &["add", "big_array.py"]);
    run_git(&repo, &["commit", "-q", "-m", "initial big_array"]);

    // 1. Clean 1-function edit: must pass (rc=0, 0 diagnostics) well within latency budget.
    let clean_edit = src.replacen("return v_27\n", "return v_27 + 1\n", 1);
    std::fs::write(&target, &clean_edit).unwrap();

    let t0 = Instant::now();
    let out = Command::new(bin)
        .current_dir(&repo)
        .args(["check", "--diff", "--format", "json"])
        .output()
        .expect("riffty check --diff should run");
    let wall_ms = t0.elapsed().as_millis();

    assert!(
        out.status.success(),
        "clean diff should exit 0; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON check report");
    assert_eq!(report["diagnostics_count"].as_u64(), Some(0));

    // O(F * L) regression would take > 15s in debug and > 2s in release; enforce a strict ceiling.
    let budget_ms: u128 = if cfg!(debug_assertions) { 5_000 } else { 500 };
    assert!(
        wall_ms < budget_ms,
        "riffty check --diff on 5,400-line / 180-fn Python file took {wall_ms} ms (budget < {budget_ms} ms)"
    );

    // 2. Introduce an undefined name in the diff hunk: F821 must be caught with high confidence.
    let buggy_edit = src.replacen("return v_27\n", "return v_27 + undefined_q03_symbol\n", 1);
    std::fs::write(&target, &buggy_edit).unwrap();

    let out_bug = Command::new(bin)
        .current_dir(&repo)
        .args(["check", "--diff", "--format", "json"])
        .output()
        .expect("riffty check --diff (buggy) should run");
    assert_eq!(
        out_bug.status.code(),
        Some(1),
        "F821 undefined name must fail check with exit code 1"
    );
    let bug_report: serde_json::Value =
        serde_json::from_slice(&out_bug.stdout).expect("valid JSON check report");
    let diags = bug_report["diagnostics"]
        .as_array()
        .expect("diagnostics array");
    let f821 = diags
        .iter()
        .find(|d| d["rule_id"].as_str() == Some("F821"))
        .expect("F821 diagnostic must be emitted");
    assert_eq!(f821["confidence"].as_str(), Some("high"));

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn q03_confidence_high_suppresses_defensive_smells_and_keeps_high_confidence_bugs() {
    let bin = env!("CARGO_BIN_EXE_riffty");
    let root = make_temp_dir("confidence_tiers");

    // JS file containing BOTH:
    // - High-confidence deterministic bug (`JSTS-TYPEOF-NULL-001`, Severity::Error -> confidence "high")
    // - Heuristic defensive smell (`JSTS-STATIC-TZOFFSET-001`, Severity::Warning -> confidence "medium")
    let js_path = root.join("sample.js");
    std::fs::write(
        &js_path,
        concat!(
            "const cachedOffset = new Date().getTimezoneOffset();\n",
            "export function inspect(input) {\n",
            "  if (typeof input === \"object\") {\n",
            "    return Object.keys(input).length + cachedOffset;\n",
            "  }\n",
            "  return 0;\n",
            "}\n",
        ),
    )
    .unwrap();

    // Python file containing BOTH:
    // - High-confidence deterministic bug (`F821` undefined name -> confidence "high")
    // - Heuristic defensive smell (`PY-FALSY-ZERO-OR-001`, Severity::Warning -> confidence "medium")
    let py_path = root.join("sample.py");
    std::fs::write(
        &py_path,
        concat!(
            "def compute(step=None, default_step=1):\n",
            "    s = step or default_step\n",
            "    return s + missing_symbol_xyz\n",
        ),
    )
    .unwrap();

    // 1. `--profile bug-hunt --confidence all` emits BOTH high and medium diagnostics.
    let out_all = Command::new(bin)
        .args([
            "check",
            js_path.to_str().unwrap(),
            py_path.to_str().unwrap(),
            "--profile",
            "bug-hunt",
            "--confidence",
            "all",
            "--format",
            "json",
        ])
        .output()
        .expect("riffty check --confidence all should run");
    let rep_all: serde_json::Value =
        serde_json::from_slice(&out_all.stdout).expect("valid JSON report (all)");
    let diags_all = rep_all["diagnostics"]
        .as_array()
        .expect("diagnostics array");

    assert!(
        diags_all
            .iter()
            .any(|d| d["rule_id"] == "JSTS-TYPEOF-NULL-001" && d["confidence"] == "high"),
        "expected JSTS-TYPEOF-NULL-001 (high) in --confidence all: {diags_all:?}"
    );
    assert!(
        diags_all
            .iter()
            .any(|d| d["rule_id"] == "F821" && d["confidence"] == "high"),
        "expected F821 (high) in --confidence all: {diags_all:?}"
    );
    assert!(
        diags_all
            .iter()
            .any(|d| d["rule_id"] == "JSTS-STATIC-TZOFFSET-001" && d["confidence"] == "medium"),
        "expected JSTS-STATIC-TZOFFSET-001 (medium) in --confidence all: {diags_all:?}"
    );

    // 2. `--profile bug-hunt --confidence high` keeps high-confidence bugs and suppresses medium smells.
    let out_high = Command::new(bin)
        .args([
            "check",
            js_path.to_str().unwrap(),
            py_path.to_str().unwrap(),
            "--profile",
            "bug-hunt",
            "--confidence",
            "high",
            "--format",
            "json",
        ])
        .output()
        .expect("riffty check --confidence high should run");
    let rep_high: serde_json::Value =
        serde_json::from_slice(&out_high.stdout).expect("valid JSON report (high)");
    let diags_high = rep_high["diagnostics"]
        .as_array()
        .expect("diagnostics array");

    assert!(
        diags_high
            .iter()
            .any(|d| d["rule_id"] == "JSTS-TYPEOF-NULL-001" && d["confidence"] == "high"),
        "expected JSTS-TYPEOF-NULL-001 retained in --confidence high: {diags_high:?}"
    );
    assert!(
        diags_high
            .iter()
            .any(|d| d["rule_id"] == "F821" && d["confidence"] == "high"),
        "expected F821 retained in --confidence high: {diags_high:?}"
    );
    assert!(
        diags_high
            .iter()
            .all(|d| d["confidence"].as_str() == Some("high")),
        "expected ONLY high-confidence diagnostics under --confidence high, got: {diags_high:?}"
    );
    assert!(
        !diags_high
            .iter()
            .any(|d| d["rule_id"] == "JSTS-STATIC-TZOFFSET-001"),
        "expected medium smell JSTS-STATIC-TZOFFSET-001 suppressed under --confidence high"
    );

    let _ = std::fs::remove_dir_all(&root);
}
