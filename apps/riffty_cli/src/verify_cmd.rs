use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use riffty_verify::{PriorityTier, VerifyRequest, format_text_report, run_verification};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum VerifyFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Positional target source file(s) to verify (relative to `--repo` or absolute)
    #[arg(value_name = "PATHS")]
    pub paths: Vec<PathBuf>,

    /// Root directory of the target repository
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,

    /// Target source file(s) to verify (repeatable; relative to `--repo` or absolute)
    #[arg(long = "target")]
    pub targets: Vec<PathBuf>,

    /// Optional unified diff patch file to apply in Gate 4 instead of `riffty check --fix`
    #[arg(long)]
    pub patch: Option<PathBuf>,

    /// Optional running Docker container ID/name to execute 4-step verification inside via `docker exec`
    #[arg(long)]
    pub docker_container: Option<String>,

    /// Symbol (method, function, or class) to check for production reachability
    #[arg(long)]
    pub symbol: Option<String>,

    /// Optional rule ID hint (e.g. `JAVA-BIGDEC-001`, `JAVA-YAML-LOCALE-UPPER-001`, `JAVA-YAML-CHARSET-ISR-001`)
    #[arg(long)]
    pub rule_id: Option<String>,

    /// Optional Refaster YAML ruleset passed to `riffty check --fix`
    #[arg(long, env = "RIFFTY_RULES_PATH")]
    pub rules: Option<PathBuf>,

    /// Shell command that reproduces the bug (MUST FAIL before fix, MUST PASS after fix)
    #[arg(long)]
    pub repro_cmd: Option<String>,

    /// Optional upstream unit test command run after `--fix` to prove 0 regressions
    #[arg(long)]
    pub upstream_test_cmd: Option<String>,

    /// Restore modified target files to their original bytes after verification
    #[arg(long)]
    pub restore: bool,

    /// Fail (exit code 1) on `P2` (Latent / Defensive) verdicts in addition to `REJECT`
    #[arg(long)]
    pub strict: bool,

    /// Output format (`text` or `json`)
    #[arg(long, value_enum, default_value_t = VerifyFormat::Text)]
    pub format: VerifyFormat,

    /// Optional path to write the JSON verification report
    #[arg(long)]
    pub output: Option<PathBuf>,
}

pub fn run_verify(args: VerifyArgs) -> ExitCode {
    let mut combined_targets = Vec::with_capacity(args.targets.len() + args.paths.len());
    for t in args.targets.into_iter().chain(args.paths) {
        if !combined_targets.contains(&t) {
            combined_targets.push(t);
        }
    }
    if combined_targets.is_empty() && args.patch.is_none() {
        eprintln!(
            "riffty verify error: at least one target path, --target, or --patch is required"
        );
        return ExitCode::from(2);
    }

    let req = VerifyRequest {
        repo_root: args.repo,
        targets: combined_targets,
        symbol: args.symbol,
        rule_id: args.rule_id,
        rules_path: args.rules,
        repro_cmd: args.repro_cmd,
        upstream_test_cmd: args.upstream_test_cmd,
        riffty_bin: None,
        restore_after: args.restore,
        patch_file: args.patch,
        docker_container: args.docker_container,
    };

    let report = match run_verification(&req) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("riffty verify error: {err}");
            return ExitCode::from(2);
        }
    };

    let json_rendered = match serde_json::to_string_pretty(&report) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("riffty verify serialization error: {err}");
            return ExitCode::from(2);
        }
    };

    if let Some(out_path) = &args.output {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(err) = fs::write(out_path, format!("{json_rendered}\n")) {
            eprintln!(
                "riffty verify error: failed to write report to {}: {err}",
                out_path.display()
            );
            return ExitCode::from(2);
        }
    }

    match args.format {
        VerifyFormat::Text => print!("{}", format_text_report(&report)),
        VerifyFormat::Json => println!("{json_rendered}"),
    }

    match report.priority {
        PriorityTier::Reject => ExitCode::from(1),
        PriorityTier::P2 if args.strict => ExitCode::from(1),
        _ => ExitCode::SUCCESS,
    }
}
