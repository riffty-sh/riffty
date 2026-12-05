use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::domain::check_real_domain_hazard;
use crate::model::{
    CommandOutcome, DomainHazardStatus, FixGateReport, GateStatus, PriorityTier, ReachabilityClass,
    RegressionReport, ReproGateReport, RuntimeApplicability, Verdict, VerifyReport, VerifyRequest,
};
use crate::reachability::check_reachability;
use crate::runtime::check_target_runtime;

const OUTPUT_TAIL_LIMIT: usize = 800;

fn tail_string(bytes: &[u8]) -> String {
    let full = String::from_utf8_lossy(bytes);
    if full.len() <= OUTPUT_TAIL_LIMIT {
        full.trim().to_string()
    } else {
        let mut idx = full.len() - OUTPUT_TAIL_LIMIT;
        while !full.is_char_boundary(idx) {
            idx += 1;
        }
        format!("...{}", full[idx..].trim())
    }
}

fn run_shell_command(cmd: &str, cwd: &Path) -> Result<CommandOutcome, String> {
    let output = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .current_dir(cwd)
        .output()
        .map_err(|e| format!("failed to execute shell command `{cmd}`: {e}"))?;

    Ok(CommandOutcome {
        command: cmd.to_string(),
        exit_code: output.status.code().unwrap_or(-1),
        stdout_tail: tail_string(&output.stdout),
        stderr_tail: tail_string(&output.stderr),
    })
}

fn resolve_riffty_bin(explicit: Option<&PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p.clone();
    }
    if let Ok(exe) = std::env::current_exe() {
        if exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "riffty" || n == "riffty.exe")
        {
            return exe;
        }
    }
    PathBuf::from("riffty")
}

fn resolve_targets(repo_root: &Path, targets: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    if targets.is_empty() {
        return Err("at least one --target file is required".to_string());
    }
    let mut resolved = Vec::with_capacity(targets.len());
    for t in targets {
        let p = if t.is_absolute() {
            t.clone()
        } else {
            repo_root.join(t)
        };
        if !p.exists() {
            return Err(format!("target file does not exist: {}", p.display()));
        }
        resolved.push(p);
    }
    Ok(resolved)
}

fn compute_verdict(
    reach: ReachabilityClass,
    runtime: RuntimeApplicability,
    domain: DomainHazardStatus,
    repro_status: GateStatus,
    fix_status: GateStatus,
    regression_status: GateStatus,
) -> (PriorityTier, Verdict, String) {
    if reach == ReachabilityClass::TestOrDeadOnly {
        return (
            PriorityTier::Reject,
            Verdict::RejectedTestOnly,
            "Rejected: target or symbol is test/benchmark-only with zero production reachability."
                .to_string(),
        );
    }
    if repro_status == GateStatus::Fail {
        return (
            PriorityTier::Reject,
            Verdict::RejectedNotReproducible,
            "Rejected: pre-fix reproduction command did not fail on baseline (Anti-Potemkin gate)."
                .to_string(),
        );
    }
    if fix_status == GateStatus::Fail {
        return (
            PriorityTier::Reject,
            Verdict::RejectedNoFixApplied,
            "Rejected: riffty --fix either mutated 0 files or failed to turn reproduction from FAIL to PASS."
                .to_string(),
        );
    }
    if regression_status == GateStatus::Fail {
        return (
            PriorityTier::Reject,
            Verdict::RejectedRegression,
            "Rejected: upstream regression test suite failed after riffty --fix (old behavior may be intentional)."
                .to_string(),
        );
    }

    if domain == DomainHazardStatus::LatentOnly || runtime == RuntimeApplicability::DefensiveOnly {
        return (
            PriorityTier::P2,
            Verdict::LatentOrDefensive,
            "P2 (Latent / Defensive): real code pattern, but either no current finite-domain values trigger it or target runtime already mitigates it by default."
                .to_string(),
        );
    }

    if reach == ReachabilityClass::PublicApiOnly {
        return (
            PriorityTier::P1,
            Verdict::ConfirmedPublicApiBug,
            "P1 (Confirmed Public API Bug): verified real bug on public API, though 0 internal production callers exist in-repo."
                .to_string(),
        );
    }

    (
        PriorityTier::P0,
        Verdict::ConfirmedProductionBug,
        "P0 (Confirmed Production Bug): reachable in production, applicable on target runtime, and deterministically verified."
            .to_string(),
    )
}

struct RestoreGuard {
    enabled: bool,
    originals: HashMap<PathBuf, Vec<u8>>,
}

impl Drop for RestoreGuard {
    fn drop(&mut self) {
        if self.enabled {
            for (path, bytes) in &self.originals {
                let _ = fs::write(path, bytes);
            }
        }
    }
}

/// Execute the full 5-gate deterministic issue verification workflow.
pub fn run_verification(req: &VerifyRequest) -> Result<VerifyReport, String> {
    if !req.repo_root.is_dir() {
        return Err(format!(
            "repo_root does not exist or is not a directory: {}",
            req.repo_root.display()
        ));
    }

    let targets = resolve_targets(&req.repo_root, &req.targets)?;
    let target_display: Vec<String> = targets
        .iter()
        .map(|p| {
            p.strip_prefix(&req.repo_root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();

    // Gate 1: Static Reachability
    let gate1 = check_reachability(&req.repo_root, &targets, req.symbol.as_deref());

    // Gate 2: Target-Runtime Applicability
    let gate2 = check_target_runtime(&req.repo_root, req.rule_id.as_deref());

    // Gate 2b: Real-Domain Finite Enum / Switch Check
    let gate2b = check_real_domain_hazard(&targets, req.rule_id.as_deref());

    // Snapshot originals before any mutations; RAII Drop guarantees rollback even on early error.
    let mut originals: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    for t in &targets {
        let bytes =
            fs::read(t).map_err(|e| format!("failed to snapshot target {}: {e}", t.display()))?;
        originals.insert(t.clone(), bytes);
    }
    let guard = RestoreGuard {
        enabled: req.restore_after,
        originals,
    };

    // Gate 3: Pre-fix reproduction (MUST FAIL if `--repro-cmd` is provided)
    let gate3 = if let Some(repro_cmd) = &req.repro_cmd {
        let outcome = run_shell_command(repro_cmd, &req.repo_root)?;
        if outcome.exit_code != 0 {
            ReproGateReport {
                status: GateStatus::Pass,
                detail: format!(
                    "Pre-fix reproduction failed as expected (exit_code={}).",
                    outcome.exit_code
                ),
                pre_fix: Some(outcome),
            }
        } else {
            ReproGateReport {
                status: GateStatus::Fail,
                detail: "Pre-fix reproduction exited with 0 on untouched baseline (Anti-Potemkin violation)."
                    .to_string(),
                pre_fix: Some(outcome),
            }
        }
    } else {
        ReproGateReport {
            status: GateStatus::Skipped,
            pre_fix: None,
            detail: "No --repro-cmd supplied; skipped runtime FAIL proof.".to_string(),
        }
    };

    // Gate 4: Deterministic `riffty check --fix` + Post-fix reproduction (MUST PASS)
    let gate4 = if gate3.status == GateStatus::Fail {
        FixGateReport {
            status: GateStatus::Skipped,
            files_mutated: Vec::new(),
            riffty_outcome: None,
            post_fix_repro: None,
            detail: "Skipped because Gate 3 (pre-fix repro) did not fail on baseline.".to_string(),
        }
    } else {
        let riffty_bin = resolve_riffty_bin(req.riffty_bin.as_ref());
        let mut last_outcome = None;
        let mut fatal_riffty_exit: Option<i32> = None;
        for t in &targets {
            let mut cmd = Command::new(&riffty_bin);
            cmd.arg("check").arg(t).arg("--fix");
            if let Some(rules) = &req.rules_path {
                cmd.arg("--rules").arg(rules);
            }
            let out = cmd
                .current_dir(&req.repo_root)
                .output()
                .map_err(|e| format!("failed to run `{}`: {e}", riffty_bin.display()))?;
            let code = out.status.code().unwrap_or(-1);
            last_outcome = Some(CommandOutcome {
                command: format!(
                    "{} check {} --fix{}",
                    riffty_bin.display(),
                    t.display(),
                    req.rules_path
                        .as_ref()
                        .map(|r| format!(" --rules {}", r.display()))
                        .unwrap_or_default()
                ),
                exit_code: code,
                stdout_tail: tail_string(&out.stdout),
                stderr_tail: tail_string(&out.stderr),
            });
            if !(0..=1).contains(&code) {
                fatal_riffty_exit = Some(code);
                break;
            }
        }

        let mut files_mutated = Vec::new();
        for t in &targets {
            let after =
                fs::read(t).map_err(|e| format!("failed to read post-fix {}: {e}", t.display()))?;
            if guard.originals.get(t).is_some_and(|orig| orig != &after) {
                files_mutated.push(
                    t.strip_prefix(&req.repo_root)
                        .unwrap_or(t)
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }

        if let Some(code) = fatal_riffty_exit {
            FixGateReport {
                status: GateStatus::Fail,
                files_mutated,
                riffty_outcome: last_outcome,
                post_fix_repro: None,
                detail: format!("riffty check --fix exited with fatal code {code}."),
            }
        } else if files_mutated.is_empty() {
            FixGateReport {
                status: GateStatus::Fail,
                files_mutated,
                riffty_outcome: last_outcome,
                post_fix_repro: None,
                detail: "riffty check --fix mutated 0 target files.".to_string(),
            }
        } else if let Some(repro_cmd) = &req.repro_cmd {
            let post = run_shell_command(repro_cmd, &req.repo_root)?;
            if post.exit_code == 0 {
                FixGateReport {
                    status: GateStatus::Pass,
                    detail: format!(
                        "riffty --fix mutated {} file(s) and reproduction flipped FAIL -> PASS (exit_code=0).",
                        files_mutated.len()
                    ),
                    files_mutated,
                    riffty_outcome: last_outcome,
                    post_fix_repro: Some(post),
                }
            } else {
                FixGateReport {
                    status: GateStatus::Fail,
                    detail: format!(
                        "riffty --fix mutated {} file(s), but post-fix reproduction still failed (exit_code={}).",
                        files_mutated.len(),
                        post.exit_code
                    ),
                    files_mutated,
                    riffty_outcome: last_outcome,
                    post_fix_repro: Some(post),
                }
            }
        } else {
            FixGateReport {
                status: GateStatus::Pass,
                detail: format!(
                    "riffty --fix deterministically mutated {} file(s) (no --repro-cmd supplied).",
                    files_mutated.len()
                ),
                files_mutated,
                riffty_outcome: last_outcome,
                post_fix_repro: None,
            }
        }
    };

    // Gate 5: Upstream Regression Suite (optional)
    let gate5 = if gate4.status == GateStatus::Fail || gate4.status == GateStatus::Skipped {
        RegressionReport {
            status: GateStatus::Skipped,
            outcome: None,
            detail: "Skipped because Gate 4 did not produce a verified fix.".to_string(),
        }
    } else if let Some(test_cmd) = &req.upstream_test_cmd {
        let outcome = run_shell_command(test_cmd, &req.repo_root)?;
        if outcome.exit_code == 0 {
            RegressionReport {
                status: GateStatus::Pass,
                detail: "Upstream regression suite passed with exit_code=0.".to_string(),
                outcome: Some(outcome),
            }
        } else {
            RegressionReport {
                status: GateStatus::Fail,
                detail: format!(
                    "Upstream regression suite failed after fix (exit_code={}).",
                    outcome.exit_code
                ),
                outcome: Some(outcome),
            }
        }
    } else {
        RegressionReport {
            status: GateStatus::Skipped,
            outcome: None,
            detail: "No --upstream-test-cmd supplied; skipped upstream regression gate."
                .to_string(),
        }
    };

    // Drop guard explicitly restores original files when `restore_after` is true.
    drop(guard);

    let (priority, verdict, summary) = compute_verdict(
        gate1.classification,
        gate2.applicability,
        gate2b.hazard,
        gate3.status,
        gate4.status,
        gate5.status,
    );

    Ok(VerifyReport {
        repo_root: req.repo_root.display().to_string(),
        targets: target_display,
        rule_id: req.rule_id.clone(),
        gate1_reachability: gate1,
        gate2_runtime: gate2,
        gate2b_real_domain: gate2b,
        gate3_pre_fix_repro: gate3,
        gate4_deterministic_fix: gate4,
        gate5_upstream_regression: gate5,
        priority,
        verdict,
        summary,
    })
}
