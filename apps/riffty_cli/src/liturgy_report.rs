//! Automated SHA-256 Stage Liturgy Report Pipeline (`riffty report`).
//!
//! Aggregates optional structured verification artifacts (AB/BA proof JSON, performance benchmark
//! JSON, FinOps/OpenCost JSON, `memory-interaction.v1` JSONL, and deterministic checks JSON) into
//! deterministic `REPORT.md`, `REPORT.json`, and `SHA256SUMS.txt` outputs.
//! Fails closed (exit code 2) if any supplied input file is unreadable or malformed.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Stage slug (e.g., `stage-2`, `release-v0.5.0`)
    #[arg(long)]
    pub stage: String,

    /// Output directory for `REPORT.md`, `REPORT.json`, and `SHA256SUMS.txt`
    #[arg(long)]
    pub out_dir: PathBuf,

    /// Optional AB/BA proof JSON (e.g., `riffty-ab` output)
    #[arg(long)]
    pub ab_json: Option<PathBuf>,

    /// Optional performance benchmark JSON (baseline vs candidate p50/p95/p99 latencies)
    #[arg(long)]
    pub perf_json: Option<PathBuf>,

    /// Optional FinOps/OpenCost JSON (`riffty efficiency analyze --format json`)
    #[arg(long)]
    pub finops_json: Option<PathBuf>,

    /// Optional append-only `memory-interaction.v1` JSONL log
    #[arg(long)]
    pub memory_jsonl: Option<PathBuf>,

    /// Optional deterministic checks JSON (`riffty check --format json` or check-suite JSON)
    #[arg(long)]
    pub checks_json: Option<PathBuf>,

    /// Optional RFC 3339 UTC timestamp override for reproducible builds (also honors `SOURCE_DATE_EPOCH`)
    #[arg(long)]
    pub timestamp: Option<String>,

    /// Exit with code 1 when `overall_status` is `FAIL` (CI gate enforcement)
    #[arg(long, alias = "strict", default_value_t = false)]
    pub fail_on_gate_failure: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InputDigest {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricDelta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AbSummary {
    pub source_path: String,
    pub source_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub equivalent: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speedup_factor: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delta_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paired_wins: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub measured_pairs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_tests_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub regressed_tests_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotent: Option<bool>,
    pub passed_gate: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PerfSummary {
    pub source_path: String,
    pub source_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p50_ms: Option<MetricDelta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p95_ms: Option<MetricDelta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p99_ms: Option<MetricDelta>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rps: Option<MetricDelta>,
}

#[derive(Debug, Clone, Serialize)]
pub struct FinopsSummary {
    pub source_path: String,
    pub source_sha256: String,
    pub currency: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub modality: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_hourly: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimized_hourly: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hourly_delta: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hourly_savings: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_monthly: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimized_monthly: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_delta: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_savings: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline_annual: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optimized_annual: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annual_delta: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annual_savings: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub savings_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slo_passed: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemorySummary {
    pub source_path: String,
    pub source_sha256: String,
    pub entry_count: usize,
    pub advisory_only_count: usize,
    pub verdict_counts: BTreeMap<String, usize>,
    pub rsi_candidate_count: usize,
    pub rsi_candidates: Vec<String>,
    pub lessons_learned_count: usize,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub total_cached_tokens: u64,
    pub total_estimated_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckSummaryItem {
    pub name: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChecksSummary {
    pub source_path: String,
    pub source_sha256: String,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub overall_pass: bool,
    pub items: Vec<CheckSummaryItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct LiturgyReport {
    pub schema_version: String,
    pub stage: String,
    pub generated_at_utc: String,
    pub riffty_version: String,
    pub overall_status: String,
    pub inputs: BTreeMap<String, InputDigest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ab_summary: Option<AbSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perf_summary: Option<PerfSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finops_summary: Option<FinopsSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_summary: Option<MemorySummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checks_summary: Option<ChecksSummary>,
}

pub(crate) fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Convert UNIX epoch seconds to an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's civil-from-days algorithm (zero external crate dependencies).
pub(crate) fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(crate) fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc(secs)
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Validate a basic RFC 3339 UTC timestamp: `YYYY-MM-DDTHH:MM:SSZ` or
/// `YYYY-MM-DDTHH:MM:SS.<1..=9 digits>Z` with calendar/clock range checks.
pub(crate) fn is_valid_rfc3339_utc(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() < 20 {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let parse_digits = |slice: &[u8]| -> Option<u32> {
        if slice.is_empty() || !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_digits(&b[0..4]),
        parse_digits(&b[5..7]),
        parse_digits(&b[8..10]),
        parse_digits(&b[11..13]),
        parse_digits(&b[14..16]),
        parse_digits(&b[17..19]),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month) {
        return false;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return false;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let rest = &b[19..];
    if rest == b"Z" {
        return true;
    }
    if rest.starts_with(b".") && rest.ends_with(b"Z") {
        let frac = &rest[1..rest.len() - 1];
        return (1..=9).contains(&frac.len()) && frac.iter().all(|c| c.is_ascii_digit());
    }
    false
}

fn resolve_report_timestamp(
    explicit: Option<&str>,
    source_date_epoch: Option<&str>,
) -> Result<String, String> {
    if let Some(ts) = explicit {
        let trimmed = ts.trim();
        if trimmed.is_empty() || !is_valid_rfc3339_utc(trimmed) {
            return Err(format!(
                "invalid --timestamp `{trimmed}` (expected RFC 3339 UTC `YYYY-MM-DDTHH:MM:SSZ` or fractional `YYYY-MM-DDTHH:MM:SS.fffZ`)"
            ));
        }
        return Ok(trimmed.to_string());
    }
    if let Some(epoch_str) = source_date_epoch {
        let trimmed = epoch_str.trim();
        if !trimmed.is_empty() {
            let secs = trimmed.parse::<u64>().map_err(|e| {
                format!("invalid SOURCE_DATE_EPOCH `{trimmed}` (expected non-negative UNIX seconds): {e}")
            })?;
            return Ok(format_unix_secs_utc(secs));
        }
    }
    Ok(format_utc_now())
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("report");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_name = format!(".{file_name}.tmp.{}.{nanos}", std::process::id());
    let tmp_path = target
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed writing temporary file for `{}`: {e}",
            target.display()
        ));
    }

    fs::rename(&tmp_path, target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed atomically renaming `{}` into `{}`: {e}",
            tmp_path.display(),
            target.display()
        )
    })
}

pub fn run_report(args: ReportArgs) -> ExitCode {
    match generate_liturgy_report(&args) {
        Ok(outcome) => {
            println!(
                "riffty report: stage=`{}` status={} out_dir={}",
                outcome.report.stage,
                outcome.report.overall_status,
                args.out_dir.display()
            );
            println!(
                "  REPORT.json:    {} (sha256={})",
                outcome.report_json_path.display(),
                outcome.report_json_sha256
            );
            println!(
                "  REPORT.md:      {} (sha256={})",
                outcome.report_md_path.display(),
                outcome.report_md_sha256
            );
            println!("  SHA256SUMS.txt: {}", outcome.sha256sums_path.display());
            if args.fail_on_gate_failure && outcome.report.overall_status == "FAIL" {
                eprintln!(
                    "riffty report: gate failure detected (overall_status=FAIL) with --fail-on-gate-failure; exiting 1."
                );
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("riffty report error: {err}");
            ExitCode::from(2)
        }
    }
}

pub struct GeneratedReportOutcome {
    pub report: LiturgyReport,
    pub report_json_path: PathBuf,
    pub report_md_path: PathBuf,
    pub sha256sums_path: PathBuf,
    pub report_json_sha256: String,
    pub report_md_sha256: String,
}

fn read_json_file(path: &Path, label: &str) -> Result<(Value, String), String> {
    let bytes =
        fs::read(path).map_err(|e| format!("failed reading {label} `{}`: {e}", path.display()))?;
    let sha = sha256_hex_bytes(&bytes);
    let parsed: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("malformed JSON in {label} `{}`: {e}", path.display()))?;
    Ok((parsed, sha))
}

fn compute_delta(baseline: Option<f64>, candidate: Option<f64>) -> Option<MetricDelta> {
    if baseline.is_none() && candidate.is_none() {
        return None;
    }
    let delta = match (baseline, candidate) {
        (Some(b), Some(c)) => Some(c - b),
        _ => None,
    };
    let delta_pct = match (baseline, delta) {
        (Some(b), Some(d)) if b.abs() > f64::EPSILON => Some((d / b) * 100.0),
        _ => None,
    };
    Some(MetricDelta {
        baseline,
        candidate,
        delta,
        delta_pct,
    })
}

fn parse_ab_summary(path: &Path) -> Result<(AbSummary, InputDigest), String> {
    let (val, sha) = read_json_file(path, "--ab-json")?;
    let obj = val.as_object().ok_or_else(|| {
        format!(
            "malformed --ab-json `{}`: root must be a JSON object",
            path.display()
        )
    })?;

    let case_id = obj
        .get("case_id")
        .or_else(|| obj.get("id"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let verdict = obj
        .get("verdict")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let verdict_reason = obj
        .get("verdict_reason")
        .or_else(|| obj.get("reason"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    let fixed_tests_count = obj
        .get("comparison")
        .and_then(|c| c.get("fixed_tests"))
        .and_then(|a| a.as_array())
        .map(Vec::len);
    let regressed_tests_count = obj
        .get("comparison")
        .and_then(|c| c.get("regressed_tests"))
        .and_then(|a| a.as_array())
        .map(Vec::len);
    let idempotent = obj
        .get("treatment")
        .and_then(|t| t.get("idempotent"))
        .and_then(|v| v.as_bool())
        .or_else(|| obj.get("idempotent").and_then(|v| v.as_bool()));

    let perf = obj.get("perf");
    let paired_wins = perf
        .and_then(|p| p.get("paired_wins"))
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("paired_wins").and_then(|v| v.as_u64()));
    let measured_pairs = perf
        .and_then(|p| p.get("measured_pairs"))
        .and_then(|v| v.as_u64())
        .or_else(|| obj.get("measured_pairs").and_then(|v| v.as_u64()));

    let mut delta_pct = perf
        .and_then(|p| p.get("delta_pct"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("delta_pct").and_then(|v| v.as_f64()));

    let speedup_factor = obj
        .get("speedup_factor")
        .or_else(|| obj.get("speedup"))
        .and_then(|v| v.as_f64())
        .or_else(|| {
            let p = perf?;
            let higher_is_better = p
                .get("higher_is_better")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let med_a = p.get("stats_a")?.get("median")?.as_f64()?;
            let med_b = p.get("stats_b")?.get("median")?.as_f64()?;
            if higher_is_better {
                (med_a > 0.0).then_some(med_b / med_a)
            } else {
                (med_b > 0.0).then_some(med_a / med_b)
            }
        })
        .or_else(|| {
            let dur_a = obj
                .get("variant_a")
                .and_then(|v| v.get("duration_ms"))
                .and_then(|v| v.as_f64())
                .or_else(|| obj.get("baseline_ms").and_then(|v| v.as_f64()))?;
            let dur_b = obj
                .get("variant_b")
                .and_then(|v| v.get("duration_ms"))
                .and_then(|v| v.as_f64())
                .or_else(|| obj.get("candidate_ms").and_then(|v| v.as_f64()))?;
            if delta_pct.is_none() && dur_a > 0.0 {
                delta_pct = Some(((dur_b - dur_a) / dur_a) * 100.0);
            }
            (dur_b > 0.0).then_some(dur_a / dur_b)
        });

    let equivalent = obj
        .get("equivalent")
        .or_else(|| obj.get("semantic_equivalent"))
        .and_then(|v| v.as_bool())
        .or_else(|| {
            if let (Some(a), Some(b)) = (obj.get("variant_a"), obj.get("variant_b")) {
                let b_failed = b.get("failed").and_then(|v| v.as_u64()).unwrap_or(0);
                let b_errors = b.get("errors").and_then(|v| v.as_u64()).unwrap_or(0);
                let a_passed = a.get("passed").and_then(|v| v.as_u64()).unwrap_or(0);
                let b_passed = b.get("passed").and_then(|v| v.as_u64()).unwrap_or(0);
                let no_regressions = regressed_tests_count.unwrap_or(0) == 0;
                return Some(
                    b_failed == 0 && b_errors == 0 && b_passed >= a_passed && no_regressions,
                );
            }
            verdict.as_deref().map(|v| {
                let up = v.to_ascii_uppercase();
                up.contains("PROVEN") || up.contains("EQUIVALENT") || up == "PASS"
            })
        });

    let verdict_failed = verdict.as_deref().is_some_and(|v| {
        let up = v.to_ascii_uppercase();
        up.contains("FAIL")
            || up.contains("REGRESS")
            || up.contains("REJECT")
            || up.contains("TAMPER")
            || up.contains("INVALID")
    });
    let passed_gate = !verdict_failed
        && equivalent != Some(false)
        && idempotent != Some(false)
        && regressed_tests_count.unwrap_or(0) == 0;

    let path_str = path.display().to_string();
    let digest = InputDigest {
        path: path_str.clone(),
        sha256: sha.clone(),
    };
    Ok((
        AbSummary {
            source_path: path_str,
            source_sha256: sha,
            case_id,
            verdict,
            verdict_reason,
            equivalent,
            speedup_factor,
            delta_pct,
            paired_wins,
            measured_pairs,
            fixed_tests_count,
            regressed_tests_count,
            idempotent,
            passed_gate,
        },
        digest,
    ))
}

fn extract_metric(
    root: &serde_json::Map<String, Value>,
    base_obj: Option<&serde_json::Map<String, Value>>,
    cand_obj: Option<&serde_json::Map<String, Value>>,
    nested_keys: &[&str],
    flat_base_keys: &[&str],
    flat_cand_keys: &[&str],
) -> Option<MetricDelta> {
    let baseline = base_obj
        .and_then(|m| nested_keys.iter().find_map(|k| m.get(*k)?.as_f64()))
        .or_else(|| flat_base_keys.iter().find_map(|k| root.get(*k)?.as_f64()));
    let candidate = cand_obj
        .and_then(|m| nested_keys.iter().find_map(|k| m.get(*k)?.as_f64()))
        .or_else(|| flat_cand_keys.iter().find_map(|k| root.get(*k)?.as_f64()))
        .or_else(|| {
            if baseline.is_none() {
                nested_keys.iter().find_map(|k| root.get(*k)?.as_f64())
            } else {
                None
            }
        });
    compute_delta(baseline, candidate)
}

fn parse_perf_summary(path: &Path) -> Result<(PerfSummary, InputDigest), String> {
    let (val, sha) = read_json_file(path, "--perf-json")?;
    let obj = val.as_object().ok_or_else(|| {
        format!(
            "malformed --perf-json `{}`: root must be a JSON object",
            path.display()
        )
    })?;

    let base_obj = obj
        .get("baseline")
        .or_else(|| obj.get("baseline_metrics"))
        .or_else(|| obj.get("before"))
        .or_else(|| obj.get("variant_a"))
        .or_else(|| obj.get("stats_a"))
        .and_then(|v| v.as_object());
    let cand_obj = obj
        .get("optimized")
        .or_else(|| obj.get("optimized_metrics"))
        .or_else(|| obj.get("candidate"))
        .or_else(|| obj.get("after"))
        .or_else(|| obj.get("variant_b"))
        .or_else(|| obj.get("stats_b"))
        .and_then(|v| v.as_object());

    let p50_ms = extract_metric(
        obj,
        base_obj,
        cand_obj,
        &["p50_ms", "p50", "median_ms", "median"],
        &["baseline_p50_ms", "before_p50_ms", "p50_before_ms"],
        &[
            "optimized_p50_ms",
            "candidate_p50_ms",
            "after_p50_ms",
            "p50_after_ms",
        ],
    );
    let p95_ms = extract_metric(
        obj,
        base_obj,
        cand_obj,
        &["p95_ms", "p95"],
        &["baseline_p95_ms", "before_p95_ms", "p95_before_ms"],
        &[
            "optimized_p95_ms",
            "candidate_p95_ms",
            "after_p95_ms",
            "p95_after_ms",
        ],
    );
    let p99_ms = extract_metric(
        obj,
        base_obj,
        cand_obj,
        &["p99_ms", "p99"],
        &["baseline_p99_ms", "before_p99_ms", "p99_before_ms"],
        &[
            "optimized_p99_ms",
            "candidate_p99_ms",
            "after_p99_ms",
            "p99_after_ms",
        ],
    );
    let rps = extract_metric(
        obj,
        base_obj,
        cand_obj,
        &["rps", "throughput_rps"],
        &["baseline_rps", "before_rps"],
        &["optimized_rps", "candidate_rps", "after_rps"],
    );

    let path_str = path.display().to_string();
    let digest = InputDigest {
        path: path_str.clone(),
        sha256: sha.clone(),
    };
    Ok((
        PerfSummary {
            source_path: path_str,
            source_sha256: sha,
            p50_ms,
            p95_ms,
            p99_ms,
            rps,
        },
        digest,
    ))
}

fn parse_finops_summary(path: &Path) -> Result<(FinopsSummary, InputDigest), String> {
    let (val, sha) = read_json_file(path, "--finops-json")?;
    let obj = val.as_object().ok_or_else(|| {
        format!(
            "malformed --finops-json `{}`: root must be a JSON object",
            path.display()
        )
    })?;

    let base_cost = obj.get("baseline_cost").and_then(|v| v.as_object());
    let opt_cost = obj.get("optimized_cost").and_then(|v| v.as_object());

    let currency = base_cost
        .and_then(|c| c.get("currency"))
        .or_else(|| opt_cost.and_then(|c| c.get("currency")))
        .or_else(|| obj.get("currency"))
        .and_then(|v| v.as_str())
        .unwrap_or("USD")
        .to_string();
    let modality = obj
        .get("modality")
        .and_then(|v| v.as_str())
        .map(ToString::to_string);
    let cost_kind = base_cost
        .and_then(|c| c.get("kind"))
        .or_else(|| opt_cost.and_then(|c| c.get("kind")))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    let baseline_hourly = base_cost
        .and_then(|c| c.get("hourly_cost"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("baseline_hourly").and_then(|v| v.as_f64()))
        .or_else(|| obj.get("baseline_hourly_usd").and_then(|v| v.as_f64()));
    let optimized_hourly = opt_cost
        .and_then(|c| c.get("hourly_cost"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("optimized_hourly").and_then(|v| v.as_f64()))
        .or_else(|| obj.get("optimized_hourly_usd").and_then(|v| v.as_f64()));

    let baseline_monthly = base_cost
        .and_then(|c| c.get("monthly_cost"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("baseline_monthly").and_then(|v| v.as_f64()))
        .or_else(|| baseline_hourly.map(|h| h * 730.0));
    let optimized_monthly = opt_cost
        .and_then(|c| c.get("monthly_cost"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("optimized_monthly").and_then(|v| v.as_f64()))
        .or_else(|| optimized_hourly.map(|h| h * 730.0));

    let baseline_annual = base_cost
        .and_then(|c| c.get("annual_cost"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("baseline_annual").and_then(|v| v.as_f64()))
        .or_else(|| baseline_hourly.map(|h| h * 8_760.0));
    let optimized_annual = opt_cost
        .and_then(|c| c.get("annual_cost"))
        .and_then(|v| v.as_f64())
        .or_else(|| obj.get("optimized_annual").and_then(|v| v.as_f64()))
        .or_else(|| optimized_hourly.map(|h| h * 8_760.0));

    let hourly_delta = match (baseline_hourly, optimized_hourly) {
        (Some(b), Some(o)) => Some(o - b),
        _ => obj.get("hourly_delta").and_then(|v| v.as_f64()),
    };
    let hourly_savings = hourly_delta.map(|d| -d);

    let monthly_savings = obj
        .get("estimated_monthly_savings")
        .and_then(|v| v.as_f64())
        .or(match (baseline_monthly, optimized_monthly) {
            (Some(b), Some(o)) => Some(b - o),
            _ => None,
        });
    let monthly_delta = match (baseline_monthly, optimized_monthly) {
        (Some(b), Some(o)) => Some(o - b),
        _ => monthly_savings.map(|s| -s),
    };

    let annual_savings = obj
        .get("estimated_annual_savings")
        .and_then(|v| v.as_f64())
        .or(match (baseline_annual, optimized_annual) {
            (Some(b), Some(o)) => Some(b - o),
            _ => None,
        });
    let annual_delta = match (baseline_annual, optimized_annual) {
        (Some(b), Some(o)) => Some(o - b),
        _ => annual_savings.map(|s| -s),
    };

    let savings_pct = obj.get("savings_pct").and_then(|v| v.as_f64()).or_else(|| {
        match (baseline_monthly, monthly_savings) {
            (Some(b), Some(s)) if b > 0.0 => Some((s / b) * 100.0),
            _ => None,
        }
    });

    let slo_passed = obj
        .get("optimized_slo")
        .and_then(|s| s.get("passed"))
        .and_then(|v| v.as_bool())
        .or_else(|| obj.get("slo_passed").and_then(|v| v.as_bool()));

    let path_str = path.display().to_string();
    let digest = InputDigest {
        path: path_str.clone(),
        sha256: sha.clone(),
    };
    Ok((
        FinopsSummary {
            source_path: path_str,
            source_sha256: sha,
            currency,
            modality,
            cost_kind,
            baseline_hourly,
            optimized_hourly,
            hourly_delta,
            hourly_savings,
            baseline_monthly,
            optimized_monthly,
            monthly_delta,
            monthly_savings,
            baseline_annual,
            optimized_annual,
            annual_delta,
            annual_savings,
            savings_pct,
            slo_passed,
        },
        digest,
    ))
}

fn parse_memory_jsonl(path: &Path) -> Result<(MemorySummary, InputDigest), String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed reading --memory-jsonl `{}`: {e}", path.display()))?;
    let sha = sha256_hex_bytes(&bytes);
    let text = String::from_utf8(bytes)
        .map_err(|e| format!("invalid UTF-8 in --memory-jsonl `{}`: {e}", path.display()))?;

    let mut entry_count = 0usize;
    let mut advisory_only_count = 0usize;
    let mut verdict_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut rsi_set: BTreeSet<String> = BTreeSet::new();
    let mut lessons_learned_count = 0usize;
    let mut total_input_tokens = 0u64;
    let mut total_output_tokens = 0u64;
    let mut total_cached_tokens = 0u64;
    let mut total_estimated_cost_usd = 0.0f64;

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            format!(
                "malformed JSONL in --memory-jsonl `{}` at line {}: {e}",
                path.display(),
                idx + 1
            )
        })?;
        let obj = val.as_object().ok_or_else(|| {
            format!(
                "malformed JSONL in --memory-jsonl `{}` at line {}: expected JSON object",
                path.display(),
                idx + 1
            )
        })?;

        entry_count += 1;
        match obj.get("schema_version") {
            Some(sv) => match sv.as_str() {
                Some("memory-interaction.v1") => {}
                other => {
                    return Err(format!(
                        "invalid `schema_version` in --memory-jsonl `{}` at line {}: expected `memory-interaction.v1`, got `{other:?}`",
                        path.display(),
                        idx + 1
                    ));
                }
            },
            None => {
                return Err(format!(
                    "missing required `schema_version` in --memory-jsonl `{}` at line {}: expected `memory-interaction.v1`",
                    path.display(),
                    idx + 1
                ));
            }
        }
        match obj.get("advisory_only") {
            Some(adv) => match adv.as_bool() {
                Some(true) => advisory_only_count += 1,
                Some(false) => {
                    return Err(format!(
                        "policy violation in --memory-jsonl `{}` at line {}: `advisory_only` must be true (fail-closed on advisory_only=false)",
                        path.display(),
                        idx + 1
                    ));
                }
                None => {
                    return Err(format!(
                        "invalid `advisory_only` in --memory-jsonl `{}` at line {}: expected boolean true",
                        path.display(),
                        idx + 1
                    ));
                }
            },
            None => {
                return Err(format!(
                    "missing required `advisory_only` in --memory-jsonl `{}` at line {}: expected boolean true (fail-closed)",
                    path.display(),
                    idx + 1
                ));
            }
        }
        if let Some(verdict) = obj.get("verdict").and_then(|v| v.as_str()) {
            *verdict_counts.entry(verdict.to_string()).or_insert(0) += 1;
        }
        if let Some(cands) = obj.get("rsi_candidates").and_then(|v| v.as_array()) {
            for c in cands {
                if let Some(s) = c.as_str() {
                    let s_trim = s.trim();
                    if !s_trim.is_empty() {
                        rsi_set.insert(s_trim.to_string());
                    }
                }
            }
        }
        if let Some(lessons) = obj.get("lessons_learned").and_then(|v| v.as_array()) {
            lessons_learned_count += lessons.len();
        }
        if let Some(usage) = obj.get("token_usage").and_then(|v| v.as_object()) {
            total_input_tokens += usage
                .get("input_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            total_output_tokens += usage
                .get("output_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            total_cached_tokens += usage
                .get("cached_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            total_estimated_cost_usd += usage
                .get("estimated_cost_usd")
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
        }
    }

    let rsi_candidates: Vec<String> = rsi_set.into_iter().collect();
    let rsi_candidate_count = rsi_candidates.len();
    let path_str = path.display().to_string();
    let digest = InputDigest {
        path: path_str.clone(),
        sha256: sha.clone(),
    };
    Ok((
        MemorySummary {
            source_path: path_str,
            source_sha256: sha,
            entry_count,
            advisory_only_count,
            verdict_counts,
            rsi_candidate_count,
            rsi_candidates,
            lessons_learned_count,
            total_input_tokens,
            total_output_tokens,
            total_cached_tokens,
            total_estimated_cost_usd,
        },
        digest,
    ))
}

fn parse_check_item(item: &Value, index: usize) -> (CheckSummaryItem, bool) {
    let name = item
        .get("name")
        .or_else(|| item.get("check"))
        .or_else(|| item.get("id"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("check_{}", index + 1));

    let passed = item
        .get("passed")
        .and_then(|v| v.as_bool())
        .or_else(|| item.get("ok").and_then(|v| v.as_bool()))
        .or_else(|| {
            item.get("status").and_then(|v| v.as_str()).map(|s| {
                let up = s.to_ascii_uppercase();
                up == "PASS" || up == "PASSED" || up == "OK" || up == "SUCCESS"
            })
        })
        .or_else(|| {
            item.get("exit_code")
                .and_then(|v| v.as_i64())
                .map(|c| c == 0)
        })
        .unwrap_or(false);

    let status = item
        .get("status")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| if passed { "PASS" } else { "FAIL" }.to_string());

    let detail = item
        .get("detail")
        .or_else(|| item.get("details"))
        .or_else(|| item.get("message"))
        .and_then(|v| v.as_str())
        .map(ToString::to_string);

    (
        CheckSummaryItem {
            name,
            status,
            detail,
        },
        passed,
    )
}

fn parse_checks_summary(path: &Path) -> Result<(ChecksSummary, InputDigest), String> {
    let (val, sha) = read_json_file(path, "--checks-json")?;
    let mut items = Vec::new();
    let mut passed_checks = 0usize;
    let mut failed_checks = 0usize;

    if let Some(arr) = val.as_array() {
        for (idx, entry) in arr.iter().enumerate() {
            let (item, passed) = parse_check_item(entry, idx);
            if passed {
                passed_checks += 1;
            } else {
                failed_checks += 1;
            }
            items.push(item);
        }
    } else if let Some(obj) = val.as_object() {
        if let Some(arr) = obj.get("checks").and_then(|v| v.as_array()) {
            for (idx, entry) in arr.iter().enumerate() {
                let (item, passed) = parse_check_item(entry, idx);
                if passed {
                    passed_checks += 1;
                } else {
                    failed_checks += 1;
                }
                items.push(item);
            }
        } else if obj.get("suites").and_then(|v| v.as_array()).is_some()
            || obj.contains_key("suites_passed")
            || obj.contains_key("suites_failed")
        {
            if let Some(suites_arr) = obj.get("suites").and_then(|v| v.as_array())
                && !suites_arr.is_empty()
            {
                for (idx, suite) in suites_arr.iter().enumerate() {
                    let suite_id = suite
                        .get("suite_id")
                        .or_else(|| suite.get("id"))
                        .or_else(|| suite.get("name"))
                        .and_then(|v| v.as_str())
                        .map(ToString::to_string)
                        .unwrap_or_else(|| format!("suite_{}", idx + 1));
                    let name = match suite.get("title").and_then(|v| v.as_str()) {
                        Some(title) if !title.trim().is_empty() => format!("{suite_id}: {title}"),
                        _ => suite_id,
                    };
                    let status_str = suite
                        .get("status")
                        .and_then(|v| v.as_str())
                        .unwrap_or("FAIL");
                    let up = status_str.to_ascii_uppercase();
                    let passed = up == "PASS" || up == "PASSED" || up == "OK";
                    if passed {
                        passed_checks += 1;
                    } else {
                        failed_checks += 1;
                    }
                    let mut detail_parts = Vec::new();
                    if let (Some(cp), Some(ct)) = (
                        suite.get("cases_passed").and_then(|v| v.as_u64()),
                        suite.get("cases_total").and_then(|v| v.as_u64()),
                    ) {
                        detail_parts.push(format!("cases={cp}/{ct}"));
                    }
                    if let Some(dur) = suite.get("duration_ms").and_then(|v| v.as_u64()) {
                        detail_parts.push(format!("duration_ms={dur}"));
                    }
                    if let Some(errs) = suite.get("errors").and_then(|v| v.as_array())
                        && !errs.is_empty()
                    {
                        detail_parts.push(format!("errors={}", errs.len()));
                    }
                    let detail = if !detail_parts.is_empty() {
                        Some(detail_parts.join(", "))
                    } else {
                        suite
                            .get("detail")
                            .or_else(|| suite.get("message"))
                            .and_then(|v| v.as_str())
                            .map(ToString::to_string)
                    };
                    items.push(CheckSummaryItem {
                        name,
                        status: status_str.to_string(),
                        detail,
                    });
                }
            } else {
                passed_checks = obj
                    .get("suites_passed")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let s_failed = obj
                    .get("suites_failed")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                let s_skipped = obj
                    .get("suites_skipped")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0) as usize;
                failed_checks = s_failed + s_skipped;
                let status = obj
                    .get("verdict")
                    .and_then(|v| v.as_str())
                    .map(ToString::to_string)
                    .unwrap_or_else(|| {
                        if passed_checks > 0 && failed_checks == 0 {
                            "PASS".to_string()
                        } else {
                            "FAIL".to_string()
                        }
                    });
                items.push(CheckSummaryItem {
                    name: "conformance_suites".to_string(),
                    status,
                    detail: Some(format!(
                        "suites_passed={passed_checks}, suites_failed={s_failed}, suites_skipped={s_skipped}"
                    )),
                });
            }

            if obj.get("within_budget").and_then(|v| v.as_bool()) == Some(false) {
                failed_checks += 1;
                let dur = obj
                    .get("total_duration_s")
                    .and_then(|v| v.as_f64())
                    .map(|d| format!("{d:.3}s"))
                    .unwrap_or_else(|| "?".to_string());
                let budget = obj
                    .get("budget_seconds")
                    .and_then(|v| v.as_f64())
                    .map(|b| format!("{b:.1}s"))
                    .unwrap_or_else(|| "?".to_string());
                items.push(CheckSummaryItem {
                    name: "conformance_budget".to_string(),
                    status: "FAIL".to_string(),
                    detail: Some(format!("runtime={dur} exceeded budget={budget}")),
                });
            }

            if let Some(verdict) = obj.get("verdict").and_then(|v| v.as_str()) {
                let up = verdict.to_ascii_uppercase();
                let verdict_ok = up == "PASS" || up == "PASSED" || up == "OK";
                if !verdict_ok && failed_checks == 0 {
                    failed_checks += 1;
                    items.push(CheckSummaryItem {
                        name: "conformance_verdict".to_string(),
                        status: verdict.to_string(),
                        detail: Some(format!("non-passing conformance verdict `{verdict}`")),
                    });
                }
            }
        } else if obj.contains_key("diagnostics_count") && obj.contains_key("files_checked") {
            let files = obj
                .get("files_checked")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let diags = obj
                .get("diagnostics_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let healed = obj
                .get("auto_healed_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let passed = diags == 0;
            if passed {
                passed_checks = 1;
            } else {
                failed_checks = 1;
            }
            items.push(CheckSummaryItem {
                name: "riffty check".to_string(),
                status: if passed { "PASS" } else { "FAIL" }.to_string(),
                detail: Some(format!(
                    "files_checked={files}, auto_healed={healed}, remaining_diagnostics={diags}"
                )),
            });
        } else if obj.contains_key("passed") || obj.contains_key("failed") {
            passed_checks = obj.get("passed").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            failed_checks = obj.get("failed").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let status = obj
                .get("status")
                .and_then(|v| v.as_str())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    if passed_checks > 0 && failed_checks == 0 {
                        "PASS".to_string()
                    } else {
                        "FAIL".to_string()
                    }
                });
            items.push(CheckSummaryItem {
                name: "deterministic_checks".to_string(),
                status,
                detail: Some(format!("passed={passed_checks}, failed={failed_checks}")),
            });
        } else {
            return Err(format!(
                "malformed --checks-json `{}`: expected `checks` array, conformance `suites` JSON, `riffty check` JSON, or `passed`/`failed` counters",
                path.display()
            ));
        }
    } else {
        return Err(format!(
            "malformed --checks-json `{}`: root must be a JSON object or array",
            path.display()
        ));
    }

    let total_checks = passed_checks + failed_checks;
    let overall_pass = total_checks > 0 && failed_checks == 0;
    let path_str = path.display().to_string();
    let digest = InputDigest {
        path: path_str.clone(),
        sha256: sha.clone(),
    };
    Ok((
        ChecksSummary {
            source_path: path_str,
            source_sha256: sha,
            total_checks,
            passed_checks,
            failed_checks,
            overall_pass,
            items,
        },
        digest,
    ))
}

fn fmt_opt_f64(val: Option<f64>, decimals: usize, suffix: &str) -> String {
    match val {
        Some(v) => format!("{v:.prec$}{suffix}", prec = decimals),
        None => "-".to_string(),
    }
}

fn fmt_signed_f64(val: Option<f64>, decimals: usize, suffix: &str) -> String {
    match val {
        Some(v) => format!("{v:+.prec$}{suffix}", prec = decimals),
        None => "-".to_string(),
    }
}

fn render_report_markdown(report: &LiturgyReport) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# Riffty Stage Liturgy Report — `{}`\n\n",
        report.stage
    ));
    md.push_str("| Field | Value |\n");
    md.push_str("| :--- | :--- |\n");
    md.push_str(&format!("| **Schema** | `{}` |\n", report.schema_version));
    md.push_str(&format!("| **Stage** | `{}` |\n", report.stage));
    md.push_str(&format!(
        "| **Overall Status** | `{}` |\n",
        report.overall_status
    ));
    md.push_str(&format!(
        "| **Generated (UTC)** | `{}` |\n",
        report.generated_at_utc
    ));
    md.push_str(&format!(
        "| **Riffty Version** | `v{}` |\n",
        report.riffty_version
    ));

    if !report.inputs.is_empty() {
        md.push_str("\n## Verified Inputs (SHA-256)\n\n");
        md.push_str("| Input | Path | SHA-256 |\n");
        md.push_str("| :--- | :--- | :--- |\n");
        for (kind, inp) in &report.inputs {
            md.push_str(&format!(
                "| `{kind}` | `{}` | `{}` |\n",
                inp.path, inp.sha256
            ));
        }
    }

    if let Some(ref ab) = report.ab_summary {
        md.push_str("\n## AB/BA Proof Summary\n\n");
        md.push_str("| Metric | Value |\n");
        md.push_str("| :--- | :--- |\n");
        if let Some(ref cid) = ab.case_id {
            md.push_str(&format!("| Case ID | `{cid}` |\n"));
        }
        if let Some(ref v) = ab.verdict {
            md.push_str(&format!("| Verdict | `{v}` |\n"));
        }
        if let Some(eq) = ab.equivalent {
            md.push_str(&format!("| Equivalence | `{eq}` |\n"));
        }
        if let Some(sp) = ab.speedup_factor {
            md.push_str(&format!("| Speedup Factor | `{sp:.3}x` |\n"));
        }
        if let Some(dp) = ab.delta_pct {
            md.push_str(&format!("| Delta (%) | `{dp:+.2}%` |\n"));
        }
        if let (Some(wins), Some(pairs)) = (ab.paired_wins, ab.measured_pairs) {
            md.push_str(&format!("| Paired Wins | `{wins}/{pairs}` |\n"));
        }
        if let Some(idem) = ab.idempotent {
            md.push_str(&format!("| Idempotent | `{idem}` |\n"));
        }
        md.push_str(&format!("| Gate Passed | `{}` |\n", ab.passed_gate));
        if let Some(ref reason) = ab.verdict_reason {
            md.push_str(&format!("\n> {reason}\n"));
        }
    }

    if let Some(ref perf) = report.perf_summary {
        md.push_str("\n## Performance Latency Delta\n\n");
        md.push_str("| Metric | Baseline | Candidate | Delta | Delta % |\n");
        md.push_str("| :--- | :---: | :---: | :---: | :---: |\n");
        for (label, metric, unit) in [
            ("p50", &perf.p50_ms, "ms"),
            ("p95", &perf.p95_ms, "ms"),
            ("p99", &perf.p99_ms, "ms"),
            ("throughput", &perf.rps, " RPS"),
        ] {
            if let Some(m) = metric {
                md.push_str(&format!(
                    "| `{label}` | {} | {} | {} | {} |\n",
                    fmt_opt_f64(m.baseline, 3, unit),
                    fmt_opt_f64(m.candidate, 3, unit),
                    fmt_signed_f64(m.delta, 3, unit),
                    fmt_signed_f64(m.delta_pct, 2, "%"),
                ));
            }
        }
    }

    if let Some(ref fin) = report.finops_summary {
        md.push_str("\n## FinOps / OpenCost Delta\n\n");
        if let Some(ref modality) = fin.modality {
            md.push_str(&format!("- **Modality:** `{modality}`\n"));
        }
        if let Some(ref kind) = fin.cost_kind {
            md.push_str(&format!("- **Cost Provenance:** `{kind}`\n"));
        }
        if let Some(slo) = fin.slo_passed {
            md.push_str(&format!("- **Optimized SLO Passed:** `{slo}`\n"));
        }
        md.push('\n');
        let cur = &fin.currency;
        md.push_str("| Horizon | Baseline | Optimized | Cost Delta | Savings |\n");
        md.push_str("| :--- | :---: | :---: | :---: | :---: |\n");
        md.push_str(&format!(
            "| Hourly ({cur}) | {} | {} | {} | {} |\n",
            fmt_opt_f64(fin.baseline_hourly, 4, ""),
            fmt_opt_f64(fin.optimized_hourly, 4, ""),
            fmt_signed_f64(fin.hourly_delta, 4, ""),
            fmt_signed_f64(fin.hourly_savings, 4, ""),
        ));
        md.push_str(&format!(
            "| Monthly ({cur}) | {} | {} | {} | {} |\n",
            fmt_opt_f64(fin.baseline_monthly, 2, ""),
            fmt_opt_f64(fin.optimized_monthly, 2, ""),
            fmt_signed_f64(fin.monthly_delta, 2, ""),
            fmt_signed_f64(fin.monthly_savings, 2, ""),
        ));
        md.push_str(&format!(
            "| Annual ({cur}) | {} | {} | {} | {} |\n",
            fmt_opt_f64(fin.baseline_annual, 2, ""),
            fmt_opt_f64(fin.optimized_annual, 2, ""),
            fmt_signed_f64(fin.annual_delta, 2, ""),
            fmt_signed_f64(fin.annual_savings, 2, ""),
        ));
        if let Some(pct) = fin.savings_pct {
            md.push_str(&format!("\n- **Savings (%):** `{pct:+.2}%`\n"));
        }
    }

    if let Some(ref mem) = report.memory_summary {
        md.push_str("\n## Interaction Memory & RSI Candidates (`memory-interaction.v1`)\n\n");
        md.push_str(&format!(
            "- **Entries:** {} (advisory_only={})\n",
            mem.entry_count, mem.advisory_only_count
        ));
        md.push_str(&format!(
            "- **Lessons Learned Recorded:** {}\n",
            mem.lessons_learned_count
        ));
        md.push_str(&format!(
            "- **Token Usage:** input={}, output={}, cached={}, est_cost_usd=${:.4}\n",
            mem.total_input_tokens,
            mem.total_output_tokens,
            mem.total_cached_tokens,
            mem.total_estimated_cost_usd
        ));
        if !mem.verdict_counts.is_empty() {
            let breakdown = mem
                .verdict_counts
                .iter()
                .map(|(k, v)| format!("`{k}`={v}"))
                .collect::<Vec<_>>()
                .join(", ");
            md.push_str(&format!("- **Verdicts:** {breakdown}\n"));
        }
        md.push_str(&format!(
            "- **Unique RSI Candidates ({}):**\n",
            mem.rsi_candidate_count
        ));
        if mem.rsi_candidates.is_empty() {
            md.push_str("  - _None_\n");
        } else {
            for cand in &mem.rsi_candidates {
                md.push_str(&format!("  - `{cand}`\n"));
            }
        }
    }

    if let Some(ref checks) = report.checks_summary {
        md.push_str("\n## Deterministic Checks Summary\n\n");
        md.push_str(&format!(
            "- **Overall:** `{}` (passed={}/{}, failed={})\n\n",
            if checks.overall_pass { "PASS" } else { "FAIL" },
            checks.passed_checks,
            checks.total_checks,
            checks.failed_checks
        ));
        if !checks.items.is_empty() {
            md.push_str("| Check | Status | Details |\n");
            md.push_str("| :--- | :---: | :--- |\n");
            for item in &checks.items {
                let detail = item.detail.as_deref().unwrap_or("-");
                md.push_str(&format!(
                    "| `{}` | `{}` | {} |\n",
                    item.name, item.status, detail
                ));
            }
        }
    }

    md
}

pub fn generate_liturgy_report(args: &ReportArgs) -> Result<GeneratedReportOutcome, String> {
    let env_epoch = std::env::var("SOURCE_DATE_EPOCH").ok();
    generate_liturgy_report_with_epoch(args, env_epoch.as_deref())
}

fn generate_liturgy_report_with_epoch(
    args: &ReportArgs,
    source_date_epoch: Option<&str>,
) -> Result<GeneratedReportOutcome, String> {
    let stage = args.stage.trim();
    if stage.is_empty() {
        return Err("--stage must be a non-empty slug".to_string());
    }
    let generated_at_utc = resolve_report_timestamp(args.timestamp.as_deref(), source_date_epoch)?;

    let mut inputs: BTreeMap<String, InputDigest> = BTreeMap::new();

    let ab_summary = match &args.ab_json {
        Some(p) => {
            let (summary, digest) = parse_ab_summary(p)?;
            inputs.insert("ab_json".to_string(), digest);
            Some(summary)
        }
        None => None,
    };
    let perf_summary = match &args.perf_json {
        Some(p) => {
            let (summary, digest) = parse_perf_summary(p)?;
            inputs.insert("perf_json".to_string(), digest);
            Some(summary)
        }
        None => None,
    };
    let finops_summary = match &args.finops_json {
        Some(p) => {
            let (summary, digest) = parse_finops_summary(p)?;
            inputs.insert("finops_json".to_string(), digest);
            Some(summary)
        }
        None => None,
    };
    let memory_summary = match &args.memory_jsonl {
        Some(p) => {
            let (summary, digest) = parse_memory_jsonl(p)?;
            inputs.insert("memory_jsonl".to_string(), digest);
            Some(summary)
        }
        None => None,
    };
    let checks_summary = match &args.checks_json {
        Some(p) => {
            let (summary, digest) = parse_checks_summary(p)?;
            inputs.insert("checks_json".to_string(), digest);
            Some(summary)
        }
        None => None,
    };

    let any_fail = ab_summary.as_ref().is_some_and(|a| !a.passed_gate)
        || finops_summary
            .as_ref()
            .is_some_and(|f| f.slo_passed == Some(false))
        || checks_summary.as_ref().is_some_and(|c| !c.overall_pass);

    let overall_status = if any_fail {
        "FAIL".to_string()
    } else {
        "PASS".to_string()
    };

    let report = LiturgyReport {
        schema_version: "liturgy-report.v1".to_string(),
        stage: stage.to_string(),
        generated_at_utc,
        riffty_version: env!("CARGO_PKG_VERSION").to_string(),
        overall_status,
        inputs,
        ab_summary,
        perf_summary,
        finops_summary,
        memory_summary,
        checks_summary,
    };

    let mut report_json_text = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed serializing REPORT.json: {e}"))?;
    report_json_text.push('\n');

    let report_md_text = render_report_markdown(&report);

    let report_json_sha256 = sha256_hex_bytes(report_json_text.as_bytes());
    let report_md_sha256 = sha256_hex_bytes(report_md_text.as_bytes());
    let sha256sums_text =
        format!("{report_json_sha256}  REPORT.json\n{report_md_sha256}  REPORT.md\n");

    fs::create_dir_all(&args.out_dir).map_err(|e| {
        format!(
            "failed creating output directory `{}`: {e}",
            args.out_dir.display()
        )
    })?;

    let report_json_path = args.out_dir.join("REPORT.json");
    let report_md_path = args.out_dir.join("REPORT.md");
    let sha256sums_path = args.out_dir.join("SHA256SUMS.txt");

    write_file_atomic(&report_json_path, report_json_text.as_bytes())?;
    write_file_atomic(&report_md_path, report_md_text.as_bytes())?;
    write_file_atomic(&sha256sums_path, sha256sums_text.as_bytes())?;

    Ok(GeneratedReportOutcome {
        report,
        report_json_path,
        report_md_path,
        sha256sums_path,
        report_json_sha256,
        report_md_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "riffty-report-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn utc_timestamp_formatter_handles_epoch_leap_year_and_known_dates() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs_utc(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(format_unix_secs_utc(1_796_826_102), "2026-12-09T14:21:42Z");
    }

    #[test]
    fn generates_report_md_json_and_verified_sha256sums_from_all_inputs() {
        let dir = make_temp_dir("full");
        let ab_path = dir.join("ab.json");
        let perf_path = dir.join("perf.json");
        let finops_path = dir.join("finops.json");
        let mem_path = dir.join("memory.jsonl");
        let checks_path = dir.join("checks.json");
        let out_dir = dir.join("out");

        fs::write(
            &ab_path,
            r#"{
              "schema_version": 1,
              "case_id": "stage-2-fastpath",
              "verdict": "PROVEN_FIX",
              "verdict_reason": "All tests pass and latency improved",
              "treatment": { "idempotent": true },
              "variant_a": { "total": 12, "passed": 12, "failed": 0, "errors": 0, "duration_ms": 200 },
              "variant_b": { "total": 12, "passed": 12, "failed": 0, "errors": 0, "duration_ms": 100 },
              "comparison": { "fixed_tests": ["test_fast"], "regressed_tests": [] },
              "perf": {
                "metric_name": "wall_ms",
                "higher_is_better": false,
                "delta_pct": -50.0,
                "paired_wins": 5,
                "measured_pairs": 5,
                "stats_a": { "median": 200.0, "p95": 240.0 },
                "stats_b": { "median": 100.0, "p95": 120.0 }
              }
            }"#,
        )
        .unwrap();

        fs::write(
            &perf_path,
            r#"{
              "baseline": { "p50_ms": 10.0, "p95_ms": 25.0, "p99_ms": 50.0, "rps": 500.0 },
              "optimized": { "p50_ms": 6.0, "p95_ms": 15.0, "p99_ms": 30.0, "rps": 800.0 }
            }"#,
        )
        .unwrap();

        fs::write(
            &finops_path,
            r#"{
              "modality": "connected",
              "baseline_cost": { "kind": "actual_billed", "currency": "USD", "hourly_cost": 1.0, "monthly_cost": 730.0, "annual_cost": 8760.0 },
              "optimized_cost": { "kind": "actual_billed", "currency": "USD", "hourly_cost": 0.6, "monthly_cost": 438.0, "annual_cost": 5256.0 },
              "estimated_monthly_savings": 292.0,
              "estimated_annual_savings": 3504.0,
              "savings_pct": 40.0,
              "optimized_slo": { "passed": true, "violations": [] }
            }"#,
        )
        .unwrap();

        fs::write(
            &mem_path,
            concat!(
                r#"{"schema_version":"memory-interaction.v1","memory_id":"mem-001","run_id":"run-001","timestamp_utc":"2026-12-09T14:00:00Z","stage":"stage-2","advisory_only":true,"verdict":"PASS","lessons_learned":["Walk ancestors before containment check"],"rsi_candidates":["rule:cwd-containment","rule:symlink-check"],"token_usage":{"input_tokens":1000,"output_tokens":400,"cached_tokens":200,"estimated_cost_usd":0.02}}"#,
                "\n",
                r#"{"schema_version":"memory-interaction.v1","memory_id":"mem-002","run_id":"run-002","timestamp_utc":"2026-12-09T14:05:00Z","stage":"stage-2","advisory_only":true,"verdict":"PASS","lessons_learned":["Atomic 0600 write"],"rsi_candidates":["rule:symlink-check","rule:atomic-rename"],"token_usage":{"input_tokens":500,"output_tokens":250,"cached_tokens":100,"estimated_cost_usd":0.01}}"#,
                "\n"
            ),
        )
        .unwrap();

        fs::write(
            &checks_path,
            r#"{
              "checks": [
                { "name": "cargo test", "status": "PASS", "detail": "42 passed" },
                { "name": "riffty check", "status": "PASS", "detail": "0 diagnostics" }
              ]
            }"#,
        )
        .unwrap();

        let args = ReportArgs {
            stage: "stage-2".to_string(),
            out_dir: out_dir.clone(),
            ab_json: Some(ab_path),
            perf_json: Some(perf_path),
            finops_json: Some(finops_path),
            memory_jsonl: Some(mem_path),
            checks_json: Some(checks_path),
            timestamp: None,
            fail_on_gate_failure: false,
        };

        let outcome = generate_liturgy_report(&args).expect("report generation should succeed");
        assert_eq!(outcome.report.overall_status, "PASS");

        let ab = outcome.report.ab_summary.as_ref().unwrap();
        assert_eq!(ab.equivalent, Some(true));
        assert!((ab.speedup_factor.unwrap() - 2.0).abs() < 1e-6);

        let perf = outcome.report.perf_summary.as_ref().unwrap();
        assert!((perf.p50_ms.as_ref().unwrap().delta.unwrap() - (-4.0)).abs() < 1e-6);
        assert!((perf.p95_ms.as_ref().unwrap().delta.unwrap() - (-10.0)).abs() < 1e-6);
        assert!((perf.p99_ms.as_ref().unwrap().delta.unwrap() - (-20.0)).abs() < 1e-6);

        let fin = outcome.report.finops_summary.as_ref().unwrap();
        assert!((fin.hourly_delta.unwrap() - (-0.4)).abs() < 1e-6);
        assert!((fin.monthly_delta.unwrap() - (-292.0)).abs() < 1e-6);
        assert!((fin.annual_delta.unwrap() - (-3504.0)).abs() < 1e-6);

        let mem = outcome.report.memory_summary.as_ref().unwrap();
        assert_eq!(mem.entry_count, 2);
        assert_eq!(mem.rsi_candidate_count, 3);
        assert_eq!(
            mem.rsi_candidates,
            vec![
                "rule:atomic-rename".to_string(),
                "rule:cwd-containment".to_string(),
                "rule:symlink-check".to_string()
            ]
        );

        // Verify SHA256SUMS.txt matches exact bytes on disk
        let sums = fs::read_to_string(&outcome.sha256sums_path).unwrap();
        let actual_json_sha = sha256_hex_bytes(&fs::read(&outcome.report_json_path).unwrap());
        let actual_md_sha = sha256_hex_bytes(&fs::read(&outcome.report_md_path).unwrap());
        assert_eq!(
            sums,
            format!("{actual_json_sha}  REPORT.json\n{actual_md_sha}  REPORT.md\n")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fails_closed_on_malformed_json_or_missing_input() {
        let dir = make_temp_dir("fail");
        let bad_json = dir.join("bad.json");
        fs::write(&bad_json, "{ not valid json").unwrap();
        let out_dir = dir.join("out");

        let args = ReportArgs {
            stage: "stage-2".to_string(),
            out_dir: out_dir.clone(),
            ab_json: Some(bad_json),
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: None,
            timestamp: None,
            fail_on_gate_failure: false,
        };
        assert!(generate_liturgy_report(&args).is_err());
        assert!(
            !out_dir.exists(),
            "fail-closed must not write partial outputs"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reproducible_source_date_epoch_and_timestamp_yield_identical_sha256_hashes() {
        let dir = make_temp_dir("repro");
        let checks_path = dir.join("checks.json");
        fs::write(
            &checks_path,
            r#"{"checks":[{"name":"determinism","status":"PASS"}]}"#,
        )
        .unwrap();

        let out1 = dir.join("run1");
        let out2 = dir.join("run2");
        let out3 = dir.join("run3");

        let args1 = ReportArgs {
            stage: "stage-2-repro".to_string(),
            out_dir: out1.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(checks_path.clone()),
            timestamp: None,
            fail_on_gate_failure: false,
        };
        let args2 = ReportArgs {
            stage: "stage-2-repro".to_string(),
            out_dir: out2.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(checks_path.clone()),
            timestamp: None,
            fail_on_gate_failure: false,
        };
        let args3 = ReportArgs {
            stage: "stage-2-repro".to_string(),
            out_dir: out3.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(checks_path),
            timestamp: Some("2026-12-09T14:21:42Z".to_string()),
            fail_on_gate_failure: false,
        };

        let r1 = generate_liturgy_report_with_epoch(&args1, Some("1796826102")).unwrap();
        let r2 = generate_liturgy_report_with_epoch(&args2, Some("1796826102")).unwrap();
        let r3 = generate_liturgy_report_with_epoch(&args3, None).unwrap();

        assert_eq!(r1.report.generated_at_utc, "2026-12-09T14:21:42Z");
        assert_eq!(r1.report_json_sha256, r2.report_json_sha256);
        assert_eq!(r1.report_md_sha256, r2.report_md_sha256);
        assert_eq!(r1.report_json_sha256, r3.report_json_sha256);
        assert_eq!(r1.report_md_sha256, r3.report_md_sha256);

        assert_eq!(
            fs::read(&r1.report_json_path).unwrap(),
            fs::read(&r2.report_json_path).unwrap()
        );
        assert_eq!(
            fs::read(&r1.report_md_path).unwrap(),
            fs::read(&r2.report_md_path).unwrap()
        );
        assert_eq!(
            fs::read(&r1.sha256sums_path).unwrap(),
            fs::read(&r2.sha256sums_path).unwrap()
        );

        // Invalid SOURCE_DATE_EPOCH must fail closed
        assert!(generate_liturgy_report_with_epoch(&args1, Some("not-a-number")).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn memory_jsonl_fails_closed_on_advisory_only_false_or_invalid_schema_version() {
        let dir = make_temp_dir("mem_fail");

        let bad_adv = dir.join("bad_advisory.jsonl");
        fs::write(
            &bad_adv,
            r#"{"schema_version":"memory-interaction.v1","memory_id":"m1","run_id":"r1","timestamp_utc":"2026-12-09T14:00:00Z","stage":"stage-2","advisory_only":false,"verdict":"PASS","lessons_learned":[],"rsi_candidates":[]}"#,
        )
        .unwrap();
        let out_adv = dir.join("out_adv");
        let err_adv = generate_liturgy_report(&ReportArgs {
            stage: "stage-2".to_string(),
            out_dir: out_adv.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: Some(bad_adv),
            checks_json: None,
            timestamp: None,
            fail_on_gate_failure: false,
        })
        .err()
        .expect("advisory_only=false must fail closed");
        assert!(
            err_adv.contains("advisory_only"),
            "unexpected error: {err_adv}"
        );
        assert!(!out_adv.exists());

        let bad_schema = dir.join("bad_schema.jsonl");
        fs::write(
            &bad_schema,
            r#"{"schema_version":"memory.interaction.v1","memory_id":"m1","run_id":"r1","timestamp_utc":"2026-12-09T14:00:00Z","stage":"stage-2","advisory_only":true,"verdict":"PASS","lessons_learned":[],"rsi_candidates":[]}"#,
        )
        .unwrap();
        let out_schema = dir.join("out_schema");
        let err_schema = generate_liturgy_report(&ReportArgs {
            stage: "stage-2".to_string(),
            out_dir: out_schema.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: Some(bad_schema),
            checks_json: None,
            timestamp: None,
            fail_on_gate_failure: false,
        })
        .err()
        .expect("non-canonical schema_version must fail closed");
        assert!(
            err_schema.contains("memory-interaction.v1"),
            "unexpected error: {err_schema}"
        );
        assert!(!out_schema.exists());

        // Missing `advisory_only` field must fail closed (CDO-R2-3)
        let missing_adv = dir.join("missing_advisory.jsonl");
        fs::write(
            &missing_adv,
            r#"{"schema_version":"memory-interaction.v1","memory_id":"m1","run_id":"r1","timestamp_utc":"2026-12-09T14:00:00Z","stage":"stage-3","verdict":"PASS","lessons_learned":[],"rsi_candidates":[]}"#,
        )
        .unwrap();
        let out_missing_adv = dir.join("out_missing_adv");
        let err_missing_adv = generate_liturgy_report(&ReportArgs {
            stage: "stage-3".to_string(),
            out_dir: out_missing_adv.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: Some(missing_adv),
            checks_json: None,
            timestamp: None,
            fail_on_gate_failure: false,
        })
        .err()
        .expect("missing advisory_only must fail closed");
        assert!(
            err_missing_adv.contains("missing required `advisory_only`"),
            "unexpected error: {err_missing_adv}"
        );
        assert!(!out_missing_adv.exists());

        // Missing `schema_version` field must fail closed (CDO-R2-3)
        let missing_sv = dir.join("missing_schema.jsonl");
        fs::write(
            &missing_sv,
            r#"{"memory_id":"m1","run_id":"r1","timestamp_utc":"2026-12-09T14:00:00Z","stage":"stage-3","advisory_only":true,"verdict":"PASS","lessons_learned":[],"rsi_candidates":[]}"#,
        )
        .unwrap();
        let out_missing_sv = dir.join("out_missing_sv");
        let err_missing_sv = generate_liturgy_report(&ReportArgs {
            stage: "stage-3".to_string(),
            out_dir: out_missing_sv.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: Some(missing_sv),
            checks_json: None,
            timestamp: None,
            fail_on_gate_failure: false,
        })
        .err()
        .expect("missing schema_version must fail closed");
        assert!(
            err_missing_sv.contains("missing required `schema_version`"),
            "unexpected error: {err_missing_sv}"
        );
        assert!(!out_missing_sv.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fail_on_gate_failure_exits_1_when_overall_status_is_fail() {
        let dir = make_temp_dir("gate_fail_exit");
        let checks_fail = dir.join("checks_fail.json");
        fs::write(
            &checks_fail,
            r#"{"checks":[{"name":"security_gate","status":"FAIL","detail":"regression"}]}"#,
        )
        .unwrap();
        let out_fail = dir.join("out_fail");
        let code_fail = run_report(ReportArgs {
            stage: "stage-3".to_string(),
            out_dir: out_fail.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(checks_fail.clone()),
            timestamp: Some("2026-12-09T15:00:00Z".to_string()),
            fail_on_gate_failure: true,
        });
        assert_eq!(
            code_fail,
            ExitCode::from(1),
            "--fail-on-gate-failure must exit 1 on overall_status=FAIL"
        );
        assert!(
            out_fail.join("REPORT.json").is_file(),
            "report artifacts should still be written before exiting 1"
        );

        // Without --fail-on-gate-failure, FAIL still exits 0
        let out_nonstrict = dir.join("out_nonstrict");
        let code_nonstrict = run_report(ReportArgs {
            stage: "stage-3".to_string(),
            out_dir: out_nonstrict,
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(checks_fail),
            timestamp: Some("2026-12-09T15:00:00Z".to_string()),
            fail_on_gate_failure: false,
        });
        assert_eq!(code_nonstrict, ExitCode::SUCCESS);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checks_json_ingests_run_conformance_py_json_out_format() {
        let dir = make_temp_dir("conformance_json");

        // 1. Passing conformance report (6/6 PASS, within_budget=true, verdict=PASS)
        let pass_path = dir.join("conformance_pass.json");
        fs::write(
            &pass_path,
            r#"{
              "tool": "riffty-assets/conformance/run_conformance.py",
              "timestamp_utc": "2026-12-09T15:00:00Z",
              "verdict": "PASS",
              "total_duration_s": 8.42,
              "budget_seconds": 30.0,
              "within_budget": true,
              "suites_total": 2,
              "suites_executed": 2,
              "suites_passed": 2,
              "suites_failed": 0,
              "suites_skipped": 0,
              "suites": [
                {
                  "suite_id": "TCK-01",
                  "title": "3-Tier License Hygiene",
                  "status": "PASS",
                  "duration_ms": 120,
                  "cases_passed": 1,
                  "cases_total": 1,
                  "cases": [],
                  "errors": []
                },
                {
                  "suite_id": "TCK-02",
                  "title": "CLI Parity & Exit Codes",
                  "status": "PASS",
                  "duration_ms": 340,
                  "cases_passed": 5,
                  "cases_total": 5,
                  "cases": [],
                  "errors": []
                }
              ]
            }"#,
        )
        .unwrap();

        let out_pass = dir.join("out_pass");
        let res_pass = generate_liturgy_report(&ReportArgs {
            stage: "stage-4b".to_string(),
            out_dir: out_pass,
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(pass_path),
            timestamp: Some("2026-12-09T15:10:00Z".to_string()),
            fail_on_gate_failure: true,
        })
        .expect("passing run_conformance.py JSON should be accepted");
        assert_eq!(res_pass.report.overall_status, "PASS");
        let cs = res_pass.report.checks_summary.as_ref().unwrap();
        assert_eq!(cs.total_checks, 2);
        assert_eq!(cs.passed_checks, 2);
        assert_eq!(cs.failed_checks, 0);
        assert!(cs.overall_pass);
        assert_eq!(cs.items[0].name, "TCK-01: 3-Tier License Hygiene");

        // 2. INCOMPLETE/SKIPPED or budget-exceeded conformance report MUST fail overall_status
        let fail_path = dir.join("conformance_incomplete.json");
        fs::write(
            &fail_path,
            r#"{
              "tool": "riffty-assets/conformance/run_conformance.py",
              "verdict": "INCOMPLETE",
              "total_duration_s": 35.5,
              "budget_seconds": 30.0,
              "within_budget": false,
              "suites_total": 2,
              "suites_executed": 1,
              "suites_passed": 1,
              "suites_failed": 0,
              "suites_skipped": 1,
              "suites": [
                {
                  "suite_id": "TCK-01",
                  "title": "3-Tier License Hygiene",
                  "status": "PASS",
                  "duration_ms": 100,
                  "cases_passed": 1,
                  "cases_total": 1,
                  "errors": []
                },
                {
                  "suite_id": "TCK-04",
                  "title": "Decision Shield Replay",
                  "status": "SKIPPED",
                  "duration_ms": 0,
                  "cases_passed": 0,
                  "cases_total": 0,
                  "errors": []
                }
              ]
            }"#,
        )
        .unwrap();

        let out_fail = dir.join("out_fail");
        let res_fail = generate_liturgy_report(&ReportArgs {
            stage: "stage-4b".to_string(),
            out_dir: out_fail,
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: Some(fail_path),
            timestamp: Some("2026-12-09T15:10:00.250Z".to_string()),
            fail_on_gate_failure: false,
        })
        .expect("incomplete conformance JSON should parse and mark overall_status=FAIL");
        assert_eq!(res_fail.report.overall_status, "FAIL");
        let cs_fail = res_fail.report.checks_summary.as_ref().unwrap();
        assert!(!cs_fail.overall_pass);
        assert_eq!(cs_fail.passed_checks, 1);
        assert_eq!(cs_fail.failed_checks, 2); // SKIPPED suite + exceeded budget

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ab_idempotent_false_fails_passed_gate_and_overall_status() {
        let dir = make_temp_dir("ab_non_idempotent");
        let ab_path = dir.join("ab_non_idem.json");
        fs::write(
            &ab_path,
            r#"{
              "case_id": "non-idem-case",
              "verdict": "PROVEN_FIX",
              "equivalent": true,
              "treatment": { "idempotent": false },
              "comparison": { "fixed_tests": ["t1"], "regressed_tests": [] }
            }"#,
        )
        .unwrap();
        let out_dir = dir.join("out");

        let outcome = generate_liturgy_report(&ReportArgs {
            stage: "stage-4b".to_string(),
            out_dir: out_dir.clone(),
            ab_json: Some(ab_path.clone()),
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: None,
            timestamp: Some("2026-12-09T15:15:00Z".to_string()),
            fail_on_gate_failure: false,
        })
        .expect("report generation should succeed and mark FAIL");
        let ab = outcome.report.ab_summary.as_ref().unwrap();
        assert_eq!(ab.idempotent, Some(false));
        assert!(!ab.passed_gate, "idempotent=false must fail ab.passed_gate");
        assert_eq!(outcome.report.overall_status, "FAIL");

        let strict_code = run_report(ReportArgs {
            stage: "stage-4b".to_string(),
            out_dir: dir.join("out_strict"),
            ab_json: Some(ab_path),
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: None,
            timestamp: Some("2026-12-09T15:15:00Z".to_string()),
            fail_on_gate_failure: true,
        });
        assert_eq!(strict_code, ExitCode::from(1));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn timestamp_validation_accepts_rfc3339_utc_and_rejects_garbage_with_exit_2() {
        for valid in [
            "1970-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "2026-12-09T15:15:06Z",
            "2026-12-09T15:15:06.1Z",
            "2026-12-09T15:15:06.123456789Z",
        ] {
            assert!(
                is_valid_rfc3339_utc(valid),
                "expected `{valid}` to be accepted"
            );
        }

        for invalid in [
            "",
            "   ",
            "not-a-timestamp",
            "2026-12-09",
            "2026-12-09 15:15:06Z",
            "2026-12-09T15:15:06",
            "2026-12-09T15:15:06+00:00",
            "2026-12-09T15:15:06.Z",
            "2026-12-09T15:15:06.1234567890Z",
            "2025-02-29T15:15:06Z",
            "2026-13-01T00:00:00Z",
            "2026-12-09T24:00:00Z",
            "2026-12-09T15:60:00Z",
            "2026-12-09T15:15:61Z",
            "2026-12-09T15:15:06Z; rm -rf /",
        ] {
            assert!(
                !is_valid_rfc3339_utc(invalid),
                "expected `{invalid}` to be rejected"
            );
        }

        let dir = make_temp_dir("bad_ts");
        let out_dir = dir.join("out");
        let code = run_report(ReportArgs {
            stage: "stage-4b".to_string(),
            out_dir: out_dir.clone(),
            ab_json: None,
            perf_json: None,
            finops_json: None,
            memory_jsonl: None,
            checks_json: None,
            timestamp: Some("garbage-not-rfc3339".to_string()),
            fail_on_gate_failure: false,
        });
        assert_eq!(code, ExitCode::from(2));
        assert!(
            !out_dir.exists(),
            "invalid --timestamp must fail closed without creating output directory"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checks_json_fails_closed_on_empty_suites_or_empty_checks() {
        let dir = make_temp_dir("empty_checks");

        for (name, payload) in [
            ("empty_suites.json", r#"{"suites":[]}"#),
            (
                "empty_suites_pass_verdict.json",
                r#"{"suites":[],"verdict":"PASS"}"#,
            ),
            ("empty_checks.json", r#"{"checks":[]}"#),
            ("empty_array.json", r#"[]"#),
            ("zero_counters.json", r#"{"passed":0,"failed":0}"#),
        ] {
            let p = dir.join(name);
            fs::write(&p, payload).unwrap();
            let out_dir = dir.join(format!("out_{name}"));
            let outcome = generate_liturgy_report(&ReportArgs {
                stage: "stage-4b-r2".to_string(),
                out_dir: out_dir.clone(),
                ab_json: None,
                perf_json: None,
                finops_json: None,
                memory_jsonl: None,
                checks_json: Some(p.clone()),
                timestamp: Some("2026-12-09T15:36:15Z".to_string()),
                fail_on_gate_failure: false,
            })
            .expect("empty checks payload should parse and fail gate closed");

            let cs = outcome.report.checks_summary.as_ref().unwrap();
            assert_eq!(cs.total_checks, 0, "expected total_checks==0 for {name}");
            assert!(!cs.overall_pass, "expected overall_pass==false for {name}");
            assert_eq!(
                outcome.report.overall_status, "FAIL",
                "expected overall_status==FAIL for {name}"
            );

            let strict_code = run_report(ReportArgs {
                stage: "stage-4b-r2".to_string(),
                out_dir: dir.join(format!("out_strict_{name}")),
                ab_json: None,
                perf_json: None,
                finops_json: None,
                memory_jsonl: None,
                checks_json: Some(p),
                timestamp: Some("2026-12-09T15:36:15Z".to_string()),
                fail_on_gate_failure: true,
            });
            assert_eq!(
                strict_code,
                ExitCode::from(1),
                "strict gate must exit 1 on empty checks payload {name}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
