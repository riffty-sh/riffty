use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Subcommand, ValueEnum};
use riffty_contract::{
    ContractCheckRequest, SUPPORTED_CONTRACT_VERSION, capture_baseline_snapshot,
    format_text_report, run_contract_check,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ContractFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
pub struct ContractArgs {
    #[command(subcommand)]
    pub command: ContractSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ContractSubcommand {
    /// Deterministically verify a component against the Riffty Component Contract Standard (v1)
    Check(ContractCheckArgs),
    /// Capture a reproducible contract baseline snapshot JSON for future compatibility checks
    Snapshot(ContractSnapshotArgs),
    /// Print supported contract schema version and exit-code semantics
    Schema,
}

#[derive(Debug, Args)]
pub struct ContractCheckArgs {
    /// Root directory of the component repository to check
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Optional explicit path to the component contract manifest (default: `riffty.contract.json`)
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Maximum verification level to execute (1=Static, 2=Build, 3=Executable, 4=Integration, 5=Security+Baseline)
    #[arg(long, default_value_t = 1)]
    pub level: u8,

    /// Core SemVer version to evaluate `core_compatibility` against (default: current `riffty` version)
    #[arg(long, default_value = env!("CARGO_PKG_VERSION"))]
    pub core_version: String,

    /// Optional explicit baseline snapshot or contract file for Level 5 breaking-change detection
    #[arg(long)]
    pub baseline: Option<PathBuf>,

    /// Treat any skipped check in requested levels as `INCOMPLETE` (exit code 2)
    #[arg(long)]
    pub strict_levels: bool,

    /// Fail if component_id does not start with `riffty-` even when `migration_target` is declared
    #[arg(long)]
    pub require_riffty_prefix: bool,

    /// Output format (`text` or `json`)
    #[arg(long, value_enum, default_value_t = ContractFormat::Text)]
    pub format: ContractFormat,

    /// Optional path to write the JSON contract verification report
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ContractSnapshotArgs {
    /// Root directory of the component repository
    #[arg(default_value = ".")]
    pub path: PathBuf,

    /// Optional explicit path to the component contract manifest
    #[arg(long)]
    pub manifest: Option<PathBuf>,

    /// Output file path for the baseline snapshot JSON
    #[arg(long)]
    pub output: PathBuf,
}

pub fn run_contract(args: ContractArgs) -> ExitCode {
    match args.command {
        ContractSubcommand::Check(check_args) => run_check(check_args),
        ContractSubcommand::Snapshot(snap_args) => run_snapshot(snap_args),
        ContractSubcommand::Schema => {
            let info = serde_json::json!({
                "supported_contract_version": SUPPORTED_CONTRACT_VERSION,
                "default_manifest": "riffty.contract.json",
                "verification_levels": {
                    "1": "Static Contract Check (manifest, schema, identity, packaging, dependencies, license, permissions, docs)",
                    "2": "Build and Package Check (artifact paths and/or build check command)",
                    "3": "Executable Contract Check (init, health, cancellation, CLI command probes with timeout & JSON schema checks)",
                    "4": "Platform Integration Check (Core independence from Cloud, registered wire contracts)",
                    "5": "Security and Compatibility Check (security posture + baseline breaking-change diff)"
                },
                "exit_codes": {
                    "0": "PASS - all executed contract checks passed",
                    "1": "FAIL - one or more mandatory contract violations detected",
                    "2": "INCOMPLETE - requested verification level could not be fully completed (skipped mandatory checks)",
                    "3": "BLOCKED - manifest unreadable or execution harness blocked"
                }
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
    }
}

fn run_check(args: ContractCheckArgs) -> ExitCode {
    let req = ContractCheckRequest {
        component_root: args.path,
        manifest_path: args.manifest,
        max_level: args.level,
        core_version: args.core_version,
        baseline_path: args.baseline,
        strict_levels: args.strict_levels,
        require_riffty_prefix: args.require_riffty_prefix,
    };

    let report = run_contract_check(&req);
    let json_rendered = match serde_json::to_string_pretty(&report) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("riffty contract check serialization error: {err}");
            return ExitCode::from(3);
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
                "riffty contract check error: failed to write {}: {err}",
                out_path.display()
            );
            return ExitCode::from(3);
        }
    }

    match args.format {
        ContractFormat::Text => print!("{}", format_text_report(&report)),
        ContractFormat::Json => println!("{json_rendered}"),
    }

    ExitCode::from(report.verdict.exit_code())
}

fn run_snapshot(args: ContractSnapshotArgs) -> ExitCode {
    match capture_baseline_snapshot(&args.path, args.manifest.as_deref()) {
        Ok(snapshot) => {
            let rendered = match serde_json::to_string_pretty(&snapshot) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("riffty contract snapshot serialization error: {err}");
                    return ExitCode::from(3);
                }
            };
            if let Some(parent) = args.output.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(err) = fs::write(&args.output, format!("{rendered}\n")) {
                eprintln!(
                    "riffty contract snapshot error: failed to write {}: {err}",
                    args.output.display()
                );
                return ExitCode::from(3);
            }
            println!(
                "Captured contract baseline snapshot for `{}` v{} -> {}",
                snapshot.contract.component_id,
                snapshot.contract.version,
                args.output.display()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("riffty contract snapshot error: {err}");
            ExitCode::from(3)
        }
    }
}
