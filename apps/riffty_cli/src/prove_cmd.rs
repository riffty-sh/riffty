use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Instant;

use clap::Args;
use serde::Serialize;
use serde_json::json;

use crate::models_cmd::{
    cfg_bool, cfg_path, cfg_path_list, cfg_string, load_cli_command_defaults,
};

#[derive(Debug, Args)]
pub struct ProveArgs {
    /// Target repository root (defaults to `commands.riffty.prove.repo` or `.`)
    #[arg(long)]
    pub repo: Option<PathBuf>,

    /// Target source file(s) to verify (relative to `--repo` or absolute; repeatable)
    #[arg(long = "target")]
    pub targets: Vec<PathBuf>,

    /// Symbol (method, function, or class) to verify for production reachability
    #[arg(long)]
    pub symbol: Option<String>,

    /// Refaster YAML ruleset file or directory (used for rules validate, rules test, and verify)
    #[arg(long, env = "RIFFTY_RULES_PATH")]
    pub rules: Option<PathBuf>,

    /// Bug reproduction command (MUST FAIL before fix, MUST PASS after fix)
    #[arg(long)]
    pub repro_cmd: Option<String>,

    /// Upstream test suite command run after `--fix` to prove 0 regressions
    #[arg(long)]
    pub upstream_test_cmd: Option<String>,

    /// Optional AB/BA manifest (`ab-case.toml`) for interleaved performance benchmarking
    #[arg(long)]
    pub ab_manifest: Option<PathBuf>,

    /// Optional path to an existing `ab_report.json` to cryptographically attest
    #[arg(long)]
    pub ab_report: Option<PathBuf>,

    /// Optional baseline workload telemetry JSON for `riffty efficiency analyze`
    #[arg(long)]
    pub baseline_telemetry: Option<PathBuf>,

    /// Optional optimized workload telemetry JSON for `riffty efficiency analyze`
    #[arg(long)]
    pub optimized_telemetry: Option<PathBuf>,

    /// Restore modified files after `riffty verify` completes
    #[arg(long)]
    pub restore: bool,

    /// Fail closed on P2 verdicts in `riffty verify`
    #[arg(long)]
    pub strict: bool,

    /// Emit machine-readable JSON summary to stdout
    #[arg(long)]
    pub json: bool,

    /// Optional path to write the unified `prove_report.json`
    #[arg(long)]
    pub out_json: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProveGateResult {
    pub gate: String,
    pub command: String,
    pub status: String,
    pub exit_code: i32,
    pub elapsed_ms: u128,
    pub stdout_tail: String,
    pub stderr_tail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProveReport {
    pub schema_version: String,
    pub repo: String,
    pub overall_status: String,
    pub passed_gates: usize,
    pub failed_gates: usize,
    pub skipped_gates: usize,
    pub total_elapsed_ms: u128,
    pub gates: Vec<ProveGateResult>,
}

fn tail_lines(text: &str, max_lines: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn run_gate(exe: &Path, gate: &str, args: &[String]) -> ProveGateResult {
    let started = Instant::now();
    let display_cmd = format!("riffty {}", args.join(" "));
    match Command::new(exe).args(args).output() {
        Ok(out) => {
            let code = out.status.code().unwrap_or(1);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            ProveGateResult {
                gate: gate.to_string(),
                command: display_cmd,
                status: if out.status.success() {
                    "PASS".to_string()
                } else {
                    "FAIL".to_string()
                },
                exit_code: code,
                elapsed_ms: started.elapsed().as_millis(),
                stdout_tail: tail_lines(&stdout, 15),
                stderr_tail: tail_lines(&stderr, 15),
            }
        }
        Err(err) => ProveGateResult {
            gate: gate.to_string(),
            command: display_cmd,
            status: "FAIL".to_string(),
            exit_code: 127,
            elapsed_ms: started.elapsed().as_millis(),
            stdout_tail: String::new(),
            stderr_tail: format!("failed to spawn {}: {err}", exe.display()),
        },
    }
}

fn skipped_gate(gate: &str, reason: &str) -> ProveGateResult {
    ProveGateResult {
        gate: gate.to_string(),
        command: String::new(),
        status: "SKIPPED".to_string(),
        exit_code: 0,
        elapsed_ms: 0,
        stdout_tail: reason.to_string(),
        stderr_tail: String::new(),
    }
}

pub fn run_prove(mut args: ProveArgs) -> ExitCode {
    let started_all = Instant::now();
    let pre_cfg = load_cli_command_defaults("riffty.prove", args.repo.as_deref());
    let repo = args
        .repo
        .clone()
        .or_else(|| cfg_path(&pre_cfg, "repo"))
        .unwrap_or_else(|| PathBuf::from("."));

    // Reload with repo-local `.riffty/cli.yml` precedence
    let prove_cfg = load_cli_command_defaults("riffty.prove", Some(repo.as_path()));
    let verify_cfg = load_cli_command_defaults("riffty.verify", Some(repo.as_path()));

    if args.targets.is_empty() {
        args.targets = cfg_path_list(&prove_cfg, "targets");
        if args.targets.is_empty() {
            args.targets = cfg_path_list(&prove_cfg, "target");
        }
        if args.targets.is_empty() {
            args.targets = cfg_path_list(&verify_cfg, "targets");
        }
        if args.targets.is_empty() {
            args.targets = cfg_path_list(&verify_cfg, "target");
        }
    }
    if args.symbol.is_none() {
        args.symbol = cfg_string(&prove_cfg, "symbol").or_else(|| cfg_string(&verify_cfg, "symbol"));
    }
    if args.rules.is_none() {
        args.rules = cfg_path(&prove_cfg, "rules").or_else(|| cfg_path(&verify_cfg, "rules"));
    }
    if args.repro_cmd.is_none() {
        args.repro_cmd =
            cfg_string(&prove_cfg, "repro_cmd").or_else(|| cfg_string(&verify_cfg, "repro_cmd"));
    }
    if args.upstream_test_cmd.is_none() {
        args.upstream_test_cmd = cfg_string(&prove_cfg, "upstream_test_cmd")
            .or_else(|| cfg_string(&verify_cfg, "upstream_test_cmd"));
    }
    if args.ab_manifest.is_none() {
        args.ab_manifest = cfg_path(&prove_cfg, "ab_manifest");
    }
    if args.ab_report.is_none() {
        args.ab_report = cfg_path(&prove_cfg, "ab_report");
    }
    if args.baseline_telemetry.is_none() {
        args.baseline_telemetry = cfg_path(&prove_cfg, "baseline_telemetry");
    }
    if args.optimized_telemetry.is_none() {
        args.optimized_telemetry = cfg_path(&prove_cfg, "optimized_telemetry");
    }
    if !args.strict && cfg_bool(&prove_cfg, "strict").unwrap_or(false) {
        args.strict = true;
    }
    if !args.restore && cfg_bool(&prove_cfg, "restore").unwrap_or(false) {
        args.restore = true;
    }
    if args.out_json.is_none() {
        args.out_json = cfg_path(&prove_cfg, "out_json");
    }

    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("riffty prove error: cannot resolve current executable: {e}");
            return ExitCode::from(2);
        }
    };

    let mut gates: Vec<ProveGateResult> = Vec::new();
    let mut any_failed = false;

    // Gate 1 & 2: rules validate --strict-unique + rules test
    if let Some(ref rules_path) = args.rules {
        let r_str = rules_path.display().to_string();
        let g1 = run_gate(
            &exe,
            "1_rules_validate",
            &[
                "rules".into(),
                "validate".into(),
                "--strict-unique".into(),
                r_str.clone(),
            ],
        );
        if g1.status == "FAIL" {
            any_failed = true;
        }
        gates.push(g1);

        let g2 = run_gate(&exe, "2_rules_test", &["rules".into(), "test".into(), r_str]);
        if g2.status == "FAIL" {
            any_failed = true;
        }
        gates.push(g2);
    } else {
        gates.push(skipped_gate(
            "1_rules_validate",
            "No `--rules` or `prove.rules` configured in cli.yml",
        ));
        gates.push(skipped_gate(
            "2_rules_test",
            "No `--rules` or `prove.rules` configured in cli.yml",
        ));
    }

    // Gate 3: 5-gate Anti-Potemkin verification (`riffty verify`)
    if !args.targets.is_empty() {
        let mut v_args: Vec<String> = vec![
            "verify".into(),
            "--repo".into(),
            repo.display().to_string(),
            "--format".into(),
            "json".into(),
        ];
        for t in &args.targets {
            v_args.push("--target".into());
            v_args.push(t.display().to_string());
        }
        if let Some(ref sym) = args.symbol {
            v_args.push("--symbol".into());
            v_args.push(sym.clone());
        }
        if let Some(ref rules_path) = args.rules {
            v_args.push("--rules".into());
            v_args.push(rules_path.display().to_string());
        }
        if let Some(ref rc) = args.repro_cmd {
            v_args.push("--repro-cmd".into());
            v_args.push(rc.clone());
        }
        if let Some(ref uc) = args.upstream_test_cmd {
            v_args.push("--upstream-test-cmd".into());
            v_args.push(uc.clone());
        }
        if args.strict {
            v_args.push("--strict".into());
        }
        if args.restore || args.ab_manifest.is_some() {
            v_args.push("--restore".into());
        }
        let g3 = run_gate(&exe, "3_verify_5gate", &v_args);
        if g3.status == "FAIL" {
            any_failed = true;
        }
        gates.push(g3);
    } else {
        gates.push(skipped_gate(
            "3_verify_5gate",
            "No `--target` or `prove.target` configured in cli.yml",
        ));
    }

    // Gate 4: Interleaved AB/BA empirical benchmark (`riffty ab run`)
    let ab_out_dir = args
        .out_json
        .as_ref()
        .and_then(|p| p.parent())
        .map(|p| p.join("ab_out"))
        .unwrap_or_else(|| repo.join(".riffty").join("ab_out"));
    let mut effective_ab_report = args.ab_report.clone();

    if let Some(ref manifest) = args.ab_manifest {
        let _ = fs::create_dir_all(&ab_out_dir);
        let g4 = run_gate(
            &exe,
            "4_ab_run",
            &[
                "ab".into(),
                "run".into(),
                "--allow-exec".into(),
                "--repo-dir".into(),
                repo.display().to_string(),
                "--out-dir".into(),
                ab_out_dir.display().to_string(),
                manifest.display().to_string(),
            ],
        );
        if g4.status == "FAIL" {
            any_failed = true;
        } else if effective_ab_report.is_none() {
            let candidate_report = ab_out_dir.join("ab_report.json");
            if candidate_report.is_file() {
                effective_ab_report = Some(candidate_report);
            }
        }
        gates.push(g4);
    } else {
        gates.push(skipped_gate(
            "4_ab_run",
            "No `--ab-manifest` or `prove.ab_manifest` configured in cli.yml",
        ));
    }

    // Gate 5: Cryptographic attestation verification (`riffty ab verify-report`)
    if let Some(ref ab_rep) = effective_ab_report {
        let g5 = run_gate(
            &exe,
            "5_ab_attest",
            &[
                "ab".into(),
                "verify-report".into(),
                ab_rep.display().to_string(),
            ],
        );
        if g5.status == "FAIL" {
            any_failed = true;
        }
        gates.push(g5);
    } else {
        gates.push(skipped_gate(
            "5_ab_attest",
            "No `--ab-report` or `prove.ab_report` configured in cli.yml",
        ));
    }

    // Gate 6: FinOps workload efficiency & projected savings (`riffty efficiency analyze`)
    let mut base_t_opt = args.baseline_telemetry.clone();
    let mut opt_t_opt = args.optimized_telemetry.clone();
    if (base_t_opt.is_none() || opt_t_opt.is_none())
        && let Some(ref ab_rep) = effective_ab_report
        && let Ok(raw) = fs::read_to_string(ab_rep)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        let base_ms = v
            .pointer("/perf/baseline_median")
            .and_then(|x| x.as_f64())
            .or_else(|| v.pointer("/baseline_test/duration_ms").and_then(|x| x.as_f64()))
            .unwrap_or(1.0);
        let opt_ms = v
            .pointer("/perf/treatment_median")
            .and_then(|x| x.as_f64())
            .or_else(|| v.pointer("/treatment_test/duration_ms").and_then(|x| x.as_f64()))
            .unwrap_or(base_ms);
        let base_total = v
            .pointer("/baseline_test/total")
            .and_then(|x| x.as_u64())
            .unwrap_or(1)
            .max(1);
        let base_fail = v
            .pointer("/baseline_test/failed")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let opt_total = v
            .pointer("/treatment_test/total")
            .and_then(|x| x.as_u64())
            .unwrap_or(base_total)
            .max(1);
        let opt_fail = v
            .pointer("/treatment_test/failed")
            .and_then(|x| x.as_u64())
            .unwrap_or(0);
        let b_path = ab_out_dir.join("baseline_telemetry.json");
        let o_path = ab_out_dir.join("optimized_telemetry.json");
        let _ = fs::create_dir_all(&ab_out_dir);
        let b_json = json!({
            "p50_ms": base_ms,
            "p95_ms": base_ms,
            "p99_ms": base_ms,
            "requests_total": base_total,
            "errors_total": base_fail
        });
        let o_json = json!({
            "p50_ms": opt_ms,
            "p95_ms": opt_ms,
            "p99_ms": opt_ms,
            "requests_total": opt_total,
            "errors_total": opt_fail
        });
        if fs::write(&b_path, serde_json::to_string_pretty(&b_json).unwrap()).is_ok()
            && fs::write(&o_path, serde_json::to_string_pretty(&o_json).unwrap()).is_ok()
        {
            base_t_opt = Some(b_path);
            opt_t_opt = Some(o_path);
        }
    }

    if let (Some(base_t), Some(opt_t)) = (base_t_opt, opt_t_opt) {
        let g6 = run_gate(
            &exe,
            "6_finops_efficiency",
            &[
                "efficiency".into(),
                "analyze".into(),
                "--baseline".into(),
                base_t.display().to_string(),
                "--optimized".into(),
                opt_t.display().to_string(),
                "--verified-only".into(),
            ],
        );
        if g6.status == "FAIL" {
            any_failed = true;
        }
        gates.push(g6);
    } else {
        gates.push(skipped_gate(
            "6_finops_efficiency",
            "No `--baseline-telemetry` + `--optimized-telemetry` configured in cli.yml",
        ));
    }

    let passed_gates = gates.iter().filter(|g| g.status == "PASS").count();
    let failed_gates = gates.iter().filter(|g| g.status == "FAIL").count();
    let skipped_gates = gates.iter().filter(|g| g.status == "SKIPPED").count();

    let overall_status = if any_failed {
        "FAIL"
    } else if passed_gates == 0 {
        "NO_GATES_CONFIGURED"
    } else {
        "PASS"
    };

    let report = ProveReport {
        schema_version: "riffty-prove.v1".to_string(),
        repo: repo.display().to_string(),
        overall_status: overall_status.to_string(),
        passed_gates,
        failed_gates,
        skipped_gates,
        total_elapsed_ms: started_all.elapsed().as_millis(),
        gates,
    };

    if let Some(ref out_path) = args.out_json {
        if let Some(parent) = out_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(payload) = serde_json::to_string_pretty(&report) {
            let _ = fs::write(out_path, format!("{payload}\n"));
        }
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "riffty prove: {} (passed={}, failed={}, skipped={}, elapsed={}ms)",
            report.overall_status,
            report.passed_gates,
            report.failed_gates,
            report.skipped_gates,
            report.total_elapsed_ms
        );
        for g in &report.gates {
            println!("  [{:7}] {:20} ({}ms)", g.status, g.gate, g.elapsed_ms);
            if g.status == "FAIL" && !g.stderr_tail.is_empty() {
                eprintln!("    stderr: {}", g.stderr_tail);
            }
        }
        if let Some(ref out_path) = args.out_json {
            println!("Report written: {}", out_path.display());
        }
    }

    if overall_status == "PASS" {
        ExitCode::SUCCESS
    } else if overall_status == "NO_GATES_CONFIGURED" {
        eprintln!(
            "{}",
            json!({
                "hint": "Configure defaults once with `riffty config set prove.rules <path>` and `riffty config set prove.target <file>` or pass CLI flags."
            })
        );
        ExitCode::from(2)
    } else {
        ExitCode::from(1)
    }
}
