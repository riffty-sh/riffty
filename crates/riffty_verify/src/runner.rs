use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

fn resolve_docker_bin() -> String {
    std::env::var("RIFFTY_DOCKER_BIN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "docker".to_string())
}

pub fn validate_docker_container_id(container: &str) -> Result<(), String> {
    let trimmed = container.trim();
    if trimmed.is_empty() {
        return Err("invalid --docker-container: container ID/name must not be empty".to_string());
    }
    if trimmed.starts_with('-') {
        return Err(format!(
            "invalid --docker-container `{trimmed}`: must not start with `-`"
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(format!(
            "invalid --docker-container `{trimmed}`: contains disallowed characters"
        ));
    }
    Ok(())
}

/// Extracts touched relative file paths from unified diff `+++ ` headers.
pub fn parse_patch_touched_files(patch_content: &str) -> Vec<String> {
    let mut files = Vec::new();
    for line in patch_content.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.split('\t').next().unwrap_or(rest).trim();
            if trimmed == "/dev/null" || trimmed.is_empty() {
                continue;
            }
            let rel = trimmed.strip_prefix("b/").unwrap_or(trimmed).to_string();
            if !files.contains(&rel) {
                files.push(rel);
            }
        }
    }
    files
}

fn run_target_command(
    cmd: &str,
    cwd: &Path,
    docker_container: Option<&str>,
    docker_bin: &str,
) -> Result<CommandOutcome, String> {
    let (output, display_cmd) = if let Some(cid) = docker_container {
        let out = Command::new(docker_bin)
            .arg("exec")
            .arg(cid)
            .arg("sh")
            .arg("-c")
            .arg(cmd)
            .output()
            .map_err(|e| format!("failed to execute `{docker_bin} exec {cid}`: {e}"))?;
        (out, format!("{docker_bin} exec {cid} sh -c {cmd:?}"))
    } else {
        let out = Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .current_dir(cwd)
            .output()
            .map_err(|e| format!("failed to execute shell command `{cmd}`: {e}"))?;
        (out, cmd.to_string())
    };

    Ok(CommandOutcome {
        command: display_cmd,
        exit_code: output.status.code().unwrap_or(-1),
        stdout_tail: tail_string(&output.stdout),
        stderr_tail: tail_string(&output.stderr),
    })
}

fn apply_or_reverse_patch(
    patch_bytes: &[u8],
    cwd: &Path,
    docker_container: Option<&str>,
    docker_bin: &str,
    reverse: bool,
) -> Result<CommandOutcome, String> {
    let patch_cmd = if reverse {
        "git apply -R --whitespace=nowarn - 2>/dev/null || patch -R -p1"
    } else {
        "git apply --whitespace=nowarn - 2>/dev/null || patch -p1"
    };

    let (mut child, display_cmd) = if let Some(cid) = docker_container {
        let child = Command::new(docker_bin)
            .arg("exec")
            .arg("-i")
            .arg(cid)
            .arg("sh")
            .arg("-c")
            .arg(patch_cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn `{docker_bin} exec -i {cid}` for patch: {e}"))?;
        (
            child,
            format!("{docker_bin} exec -i {cid} sh -c {patch_cmd:?}"),
        )
    } else {
        let child = Command::new("sh")
            .arg("-c")
            .arg(patch_cmd)
            .current_dir(cwd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn patch command `{patch_cmd}`: {e}"))?;
        (child, patch_cmd.to_string())
    };

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(patch_bytes)
            .map_err(|e| format!("failed to write patch to stdin: {e}"))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for patch command: {e}"))?;

    Ok(CommandOutcome {
        command: display_cmd,
        exit_code: output.status.code().unwrap_or(-1),
        stdout_tail: tail_string(&output.stdout),
        stderr_tail: tail_string(&output.stderr),
    })
}

struct DockerPatchRestoreGuard {
    enabled: bool,
    applied: bool,
    docker_container: String,
    docker_bin: String,
    cwd: PathBuf,
    patch_bytes: Vec<u8>,
}

impl Drop for DockerPatchRestoreGuard {
    fn drop(&mut self) {
        if self.enabled && self.applied {
            let _ = apply_or_reverse_patch(
                &self.patch_bytes,
                &self.cwd,
                Some(&self.docker_container),
                &self.docker_bin,
                true,
            );
        }
    }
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
    let docker_container = match &req.docker_container {
        Some(cid) => {
            validate_docker_container_id(cid)?;
            Some(cid.trim().to_string())
        }
        None => None,
    };
    let docker_bin = resolve_docker_bin();

    let patch_bytes_and_files: Option<(Vec<u8>, Vec<String>)> = match &req.patch_file {
        Some(patch_path) => {
            let bytes = fs::read(patch_path).map_err(|e| {
                format!(
                    "failed to read --patch file `{}`: {e}",
                    patch_path.display()
                )
            })?;
            if bytes.is_empty() {
                return Err(format!("--patch file `{}` is empty", patch_path.display()));
            }
            let text = String::from_utf8_lossy(&bytes);
            let touched = parse_patch_touched_files(&text);
            Some((bytes, touched))
        }
        None => None,
    };

    if docker_container.is_none() && !req.repo_root.is_dir() {
        return Err(format!(
            "repo_root does not exist or is not a directory: {}",
            req.repo_root.display()
        ));
    }

    // Resolve targets: if `--patch` is supplied and no explicit targets were passed, derive targets from patch headers.
    let effective_target_inputs: Vec<PathBuf> = if !req.targets.is_empty() {
        req.targets.clone()
    } else if let Some((_, ref touched)) = patch_bytes_and_files {
        touched.iter().map(PathBuf::from).collect()
    } else {
        Vec::new()
    };

    let (targets, target_display, local_targets_exist): (Vec<PathBuf>, Vec<String>, bool) =
        if docker_container.is_some() {
            let local_ok = req.repo_root.is_dir()
                && !effective_target_inputs.is_empty()
                && resolve_targets(&req.repo_root, &effective_target_inputs).is_ok();
            if local_ok {
                let resolved = resolve_targets(&req.repo_root, &effective_target_inputs)?;
                let display = resolved
                    .iter()
                    .map(|p| {
                        p.strip_prefix(&req.repo_root)
                            .unwrap_or(p)
                            .to_string_lossy()
                            .replace('\\', "/")
                    })
                    .collect();
                (resolved, display, true)
            } else {
                let display = effective_target_inputs
                    .iter()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .collect();
                (Vec::new(), display, false)
            }
        } else {
            let resolved = resolve_targets(&req.repo_root, &effective_target_inputs)?;
            let display = resolved
                .iter()
                .map(|p| {
                    p.strip_prefix(&req.repo_root)
                        .unwrap_or(p)
                        .to_string_lossy()
                        .replace('\\', "/")
                })
                .collect();
            (resolved, display, true)
        };

    // Gate 1: Static Reachability
    let gate1 = if local_targets_exist {
        check_reachability(&req.repo_root, &targets, req.symbol.as_deref())
    } else {
        crate::model::ReachabilityReport {
            status: GateStatus::Skipped,
            classification: ReachabilityClass::Skipped,
            symbol: req.symbol.clone(),
            target_in_production_tree: true,
            is_public_symbol: false,
            production_caller_files: Vec::new(),
            test_caller_files: Vec::new(),
            detail: "Skipped local static reachability (container-only verification target)."
                .to_string(),
        }
    };

    // Gate 2: Target-Runtime Applicability
    let gate2 = if req.repo_root.is_dir() && local_targets_exist {
        check_target_runtime(&req.repo_root, req.rule_id.as_deref())
    } else {
        crate::model::RuntimeReport {
            status: GateStatus::Skipped,
            applicability: RuntimeApplicability::Unknown,
            detected_ecosystem: None,
            declared_runtime: None,
            manifest_path: None,
            detail: "Skipped local manifest runtime check (container-only verification target)."
                .to_string(),
        }
    };

    // Gate 2b: Real-Domain Finite Enum / Switch Check
    let gate2b = if local_targets_exist {
        check_real_domain_hazard(&targets, req.rule_id.as_deref())
    } else {
        crate::model::RealDomainReport {
            status: GateStatus::Skipped,
            hazard: DomainHazardStatus::NotApplicable,
            matched_literals: Vec::new(),
            inspected_literals: 0,
            detail: "Skipped local real-domain check (container-only verification target)."
                .to_string(),
        }
    };

    // Snapshot local originals before any mutations; RAII Drop guarantees rollback even on early error.
    let mut originals: HashMap<PathBuf, Vec<u8>> = HashMap::new();
    if docker_container.is_none() {
        for t in &targets {
            let bytes = fs::read(t)
                .map_err(|e| format!("failed to snapshot target {}: {e}", t.display()))?;
            originals.insert(t.clone(), bytes);
        }
        if let Some((_, ref touched)) = patch_bytes_and_files {
            for rel in touched {
                let p = req.repo_root.join(rel);
                if p.is_file() && !originals.contains_key(&p) {
                    let bytes = fs::read(&p).map_err(|e| {
                        format!("failed to snapshot patch target {}: {e}", p.display())
                    })?;
                    originals.insert(p, bytes);
                }
            }
        }
    }
    let guard = RestoreGuard {
        enabled: req.restore_after && docker_container.is_none(),
        originals,
    };

    let mut docker_patch_guard = match (&docker_container, &patch_bytes_and_files) {
        (Some(cid), Some((bytes, _))) => Some(DockerPatchRestoreGuard {
            enabled: req.restore_after,
            applied: false,
            docker_container: cid.clone(),
            docker_bin: docker_bin.clone(),
            cwd: req.repo_root.clone(),
            patch_bytes: bytes.clone(),
        }),
        _ => None,
    };

    // Gate 3: Pre-fix reproduction (MUST FAIL if `--repro-cmd` is provided)
    let gate3 = if let Some(repro_cmd) = &req.repro_cmd {
        let outcome = run_target_command(
            repro_cmd,
            &req.repo_root,
            docker_container.as_deref(),
            &docker_bin,
        )?;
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

    // Gate 4: Apply `--patch` OR Deterministic `riffty check --fix` + Post-fix reproduction (MUST PASS)
    let gate4 = if gate3.status == GateStatus::Fail {
        FixGateReport {
            status: GateStatus::Skipped,
            files_mutated: Vec::new(),
            riffty_outcome: None,
            post_fix_repro: None,
            detail: "Skipped because Gate 3 (pre-fix repro) did not fail on baseline.".to_string(),
        }
    } else if let Some((ref patch_bytes, ref patch_touched)) = patch_bytes_and_files {
        let apply_outcome = apply_or_reverse_patch(
            patch_bytes,
            &req.repo_root,
            docker_container.as_deref(),
            &docker_bin,
            false,
        )?;

        if apply_outcome.exit_code != 0 {
            FixGateReport {
                status: GateStatus::Fail,
                files_mutated: Vec::new(),
                riffty_outcome: Some(apply_outcome),
                post_fix_repro: None,
                detail: "Failed to apply --patch cleanly.".to_string(),
            }
        } else {
            if let Some(ref mut dguard) = docker_patch_guard {
                dguard.applied = true;
            }
            let files_mutated = if docker_container.is_some() {
                if patch_touched.is_empty() {
                    target_display.clone()
                } else {
                    patch_touched.clone()
                }
            } else {
                let mut mutated = Vec::new();
                for (path, orig) in &guard.originals {
                    if let Ok(after) = fs::read(path)
                        && &after != orig
                    {
                        mutated.push(
                            path.strip_prefix(&req.repo_root)
                                .unwrap_or(path)
                                .to_string_lossy()
                                .replace('\\', "/"),
                        );
                    }
                }
                if mutated.is_empty() {
                    patch_touched.clone()
                } else {
                    mutated.sort();
                    mutated
                }
            };

            if let Some(repro_cmd) = &req.repro_cmd {
                let post = run_target_command(
                    repro_cmd,
                    &req.repo_root,
                    docker_container.as_deref(),
                    &docker_bin,
                )?;
                if post.exit_code == 0 {
                    FixGateReport {
                        status: GateStatus::Pass,
                        detail: format!(
                            "Applied patch ({} file(s)) and reproduction flipped FAIL -> PASS (exit_code=0).",
                            files_mutated.len()
                        ),
                        files_mutated,
                        riffty_outcome: Some(apply_outcome),
                        post_fix_repro: Some(post),
                    }
                } else {
                    FixGateReport {
                        status: GateStatus::Fail,
                        detail: format!(
                            "Applied patch ({} file(s)), but post-fix reproduction still failed (exit_code={}).",
                            files_mutated.len(),
                            post.exit_code
                        ),
                        files_mutated,
                        riffty_outcome: Some(apply_outcome),
                        post_fix_repro: Some(post),
                    }
                }
            } else {
                FixGateReport {
                    status: GateStatus::Pass,
                    detail: format!(
                        "Applied patch cleanly ({} file(s); no --repro-cmd supplied).",
                        files_mutated.len()
                    ),
                    files_mutated,
                    riffty_outcome: Some(apply_outcome),
                    post_fix_repro: None,
                }
            }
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
            let post = run_target_command(
                repro_cmd,
                &req.repo_root,
                docker_container.as_deref(),
                &docker_bin,
            )?;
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
        let outcome = run_target_command(
            test_cmd,
            &req.repo_root,
            docker_container.as_deref(),
            &docker_bin,
        )?;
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

    // Drop guards explicitly restore original files / reverse container patch when `restore_after` is true.
    drop(docker_patch_guard);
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
