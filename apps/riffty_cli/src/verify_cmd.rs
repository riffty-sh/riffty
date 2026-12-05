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
    /// Root directory of the target repository
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,

    /// Target source file(s) to verify (repeatable; relative to `--repo` or absolute)
    #[arg(long = "target", required = true)]
    pub targets: Vec<PathBuf>,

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
    let req = VerifyRequest {
        repo_root: args.repo,
        targets: args.targets,
        symbol: args.symbol,
        rule_id: args.rule_id,
        rules_path: args.rules,
        repro_cmd: args.repro_cmd,
        upstream_test_cmd: args.upstream_test_cmd,
        riffty_bin: None,
        restore_after: args.restore,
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
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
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
