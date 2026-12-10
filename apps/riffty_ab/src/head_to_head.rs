use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use riffty_ab_core::{
    CURRENT_SCHEMA_VERSION, DEFAULT_GUARD_NOISE_FLOOR_PCT, EffectClassification, SampleStats,
    classify_effect, compute_sha256_hex, compute_stats, paired_diff_ci95_and_p_value,
    welch_diff_ci95_and_p_value,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, clap::Args)]
pub struct HeadToHeadArgs {
    /// Path to shared baseline metrics JSON (eliminates cross-run baseline CPU drift)
    #[arg(long)]
    pub baseline: PathBuf,

    /// Path to Candidate A (`cand_riffty`) metrics JSON
    #[arg(long, alias = "cand-a")]
    pub cand_riffty: PathBuf,

    /// Path to Candidate B (`cand_alone`) metrics JSON
    #[arg(long, alias = "cand-b")]
    pub cand_alone: PathBuf,

    /// Case identifier for the head-to-head report
    #[arg(long, default_value = "head-to-head")]
    pub case_id: String,

    /// Primary metric name governing `overall_verdict` (e.g. `latency_ms`)
    #[arg(long)]
    pub primary_metric: Option<String>,

    /// Minimum relative delta percentage required to classify an effect as actionable (default: 2.0%)
    #[arg(long, default_value_t = DEFAULT_GUARD_NOISE_FLOOR_PCT)]
    pub threshold_pct: f64,

    /// Comma-separated list of metric names where higher values are better (e.g. `rps,throughput`)
    #[arg(long, value_delimiter = ',')]
    pub higher_is_better: Vec<String>,

    /// Optional output path for structured `HeadToHeadReport` JSON
    #[arg(long)]
    pub out_json: Option<PathBuf>,

    /// Optional output path for Markdown summary report
    #[arg(long)]
    pub out_md: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadToHeadMetricEntry {
    pub metric_name: String,
    pub higher_is_better: bool,
    pub stat_method: String,
    pub baseline_stats: SampleStats,
    pub cand_riffty_stats: SampleStats,
    pub cand_alone_stats: SampleStats,
    /// Relative median change of `cand_riffty` vs shared `baseline` (%).
    pub riffty_vs_baseline_delta_pct: f64,
    /// Relative median change of `cand_alone` vs shared `baseline` (%).
    pub alone_vs_baseline_delta_pct: f64,
    /// Shared-baseline normalized net delta: `((median_riffty - median_alone) / median_baseline) * 100.0`.
    pub baseline_normalized_net_delta_pct: f64,
    /// Direct head-to-head net delta: `((median_riffty - median_alone) / median_alone) * 100.0`.
    pub net_delta_pct: f64,
    /// Lower bound of the 95% CI for `cand_riffty - cand_alone` in native metric units.
    pub ci95_low: f64,
    /// Upper bound of the 95% CI for `cand_riffty - cand_alone` in native metric units.
    pub ci95_high: f64,
    /// Deterministic two-sided p-value for `mean(cand_riffty - cand_alone) == 0`.
    pub p_value: f64,
    /// Classification distinguishing `< threshold_pct` jitter from `>= threshold_pct` actionable effect.
    pub classification: EffectClassification,
    /// Per-metric verdict (`PASS`, `FAIL`, or `INCONCLUSIVE`).
    pub verdict: String,
    /// Head-to-head winner (`cand_riffty`, `cand_alone`, or `tie_or_inconclusive`).
    pub winner: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeadToHeadReport {
    pub schema_version: u32,
    pub case_id: String,
    pub threshold_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_metric: Option<String>,
    pub shared_baseline_source: String,
    pub cand_riffty_source: String,
    pub cand_alone_source: String,
    pub metrics: Vec<HeadToHeadMetricEntry>,
    pub overall_verdict: String,
    pub overall_classification: EffectClassification,
    pub overall_winner: String,
    pub report_sha256: String,
}

/// Extracts named numeric sample series from a metrics JSON file.
/// Supports:
/// 1. `PythonPytestReport` JSON (`latency_ms`, `cpu_us`, `peak_memory_kib` arrays)
/// 2. Nested `{ "metrics": { "<name>": [f64, ...] } }`
/// 3. Flat `{ "<name>": [f64, ...] }`
pub fn load_metric_series_map(path: &Path) -> Result<BTreeMap<String, Vec<f64>>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;

    let obj = val
        .as_object()
        .ok_or_else(|| format!("expected JSON object in {}", path.display()))?;

    let mut map = BTreeMap::new();
    let source_obj = obj
        .get("metrics")
        .and_then(|v| v.as_object())
        .unwrap_or(obj);

    for (k, v) in source_obj {
        if let Some(arr) = v.as_array() {
            let nums: Option<Vec<f64>> = arr.iter().map(|item| item.as_f64()).collect();
            if let Some(series) = nums
                && !series.is_empty()
            {
                map.insert(k.clone(), series);
            }
        }
    }

    if map.is_empty() {
        return Err(format!(
            "no non-empty numeric sample arrays found in {}",
            path.display()
        ));
    }
    Ok(map)
}

fn default_higher_is_better(metric_name: &str, overrides: &[String]) -> bool {
    if overrides.iter().any(|m| m == metric_name) {
        return true;
    }
    let lower = metric_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "rps" | "throughput" | "ops_per_sec" | "qps" | "requests_per_sec"
    )
}

fn rel_delta_pct(reference: f64, target: f64) -> f64 {
    if reference.abs() < f64::EPSILON {
        0.0
    } else {
        ((target - reference) / reference) * 100.0
    }
}

pub struct HeadToHeadConfig<'a> {
    pub case_id: &'a str,
    pub baseline_source: &'a str,
    pub cand_riffty_source: &'a str,
    pub cand_alone_source: &'a str,
    pub primary_metric: Option<&'a str>,
    pub threshold_pct: f64,
    pub higher_is_better_overrides: &'a [String],
}

pub fn build_head_to_head_report(
    cfg: &HeadToHeadConfig<'_>,
    baseline_map: &BTreeMap<String, Vec<f64>>,
    cand_riffty_map: &BTreeMap<String, Vec<f64>>,
    cand_alone_map: &BTreeMap<String, Vec<f64>>,
) -> Result<HeadToHeadReport, String> {
    let case_id = cfg.case_id;
    let baseline_source = cfg.baseline_source;
    let cand_riffty_source = cfg.cand_riffty_source;
    let cand_alone_source = cfg.cand_alone_source;
    let primary_metric = cfg.primary_metric;
    let threshold_pct = cfg.threshold_pct;
    let higher_is_better_overrides = cfg.higher_is_better_overrides;
    let mut common_metrics: Vec<&String> = baseline_map
        .keys()
        .filter(|k| cand_riffty_map.contains_key(*k) && cand_alone_map.contains_key(*k))
        .collect();
    common_metrics.sort();

    if common_metrics.is_empty() {
        return Err(
            "no common metric series found across --baseline, --cand-riffty, and --cand-alone"
                .to_string(),
        );
    }

    let mut entries = Vec::with_capacity(common_metrics.len());
    for metric_name in common_metrics {
        let base_samples = &baseline_map[metric_name];
        let riffty_samples = &cand_riffty_map[metric_name];
        let alone_samples = &cand_alone_map[metric_name];

        let baseline_stats = compute_stats(base_samples)?;
        let cand_riffty_stats = compute_stats(riffty_samples)?;
        let cand_alone_stats = compute_stats(alone_samples)?;

        let higher_is_better = default_higher_is_better(metric_name, higher_is_better_overrides);

        let riffty_vs_baseline_delta_pct =
            rel_delta_pct(baseline_stats.median, cand_riffty_stats.median);
        let alone_vs_baseline_delta_pct =
            rel_delta_pct(baseline_stats.median, cand_alone_stats.median);
        let baseline_normalized_net_delta_pct = if baseline_stats.median.abs() < f64::EPSILON {
            0.0
        } else {
            ((cand_riffty_stats.median - cand_alone_stats.median) / baseline_stats.median) * 100.0
        };
        let net_delta_pct = rel_delta_pct(cand_alone_stats.median, cand_riffty_stats.median);

        let (stat_method, ci95_low, ci95_high, p_value) =
            if riffty_samples.len() == alone_samples.len() {
                let (lo, hi, p) = paired_diff_ci95_and_p_value(alone_samples, riffty_samples);
                ("paired_t".to_string(), lo, hi, p)
            } else {
                let (lo, hi, p) = welch_diff_ci95_and_p_value(alone_samples, riffty_samples)?;
                ("welch_t".to_string(), lo, hi, p)
            };

        let classification = classify_effect(
            net_delta_pct,
            higher_is_better,
            ci95_low,
            ci95_high,
            p_value,
            threshold_pct,
        );

        let (verdict, winner) = match classification {
            EffectClassification::ActionableImprovement => {
                ("PASS".to_string(), "cand_riffty".to_string())
            }
            EffectClassification::ActionableRegression => {
                ("FAIL".to_string(), "cand_alone".to_string())
            }
            EffectClassification::SubThresholdJitter | EffectClassification::InconclusiveNoise => (
                "INCONCLUSIVE".to_string(),
                "tie_or_inconclusive".to_string(),
            ),
        };

        entries.push(HeadToHeadMetricEntry {
            metric_name: metric_name.clone(),
            higher_is_better,
            stat_method,
            baseline_stats,
            cand_riffty_stats,
            cand_alone_stats,
            riffty_vs_baseline_delta_pct,
            alone_vs_baseline_delta_pct,
            baseline_normalized_net_delta_pct,
            net_delta_pct,
            ci95_low,
            ci95_high,
            p_value,
            classification,
            verdict,
            winner,
        });
    }

    let (overall_verdict, overall_classification, overall_winner) =
        if let Some(primary) = primary_metric {
            let entry = entries
                .iter()
                .find(|e| e.metric_name == primary)
                .ok_or_else(|| {
                    format!("primary metric '{primary}' not found in common head-to-head metrics")
                })?;
            (
                entry.verdict.clone(),
                entry.classification,
                entry.winner.clone(),
            )
        } else {
            let any_fail = entries.iter().any(|e| e.verdict == "FAIL");
            let any_pass = entries.iter().any(|e| e.verdict == "PASS");
            let all_jitter = entries
                .iter()
                .all(|e| e.classification == EffectClassification::SubThresholdJitter);
            if any_fail {
                (
                    "FAIL".to_string(),
                    EffectClassification::ActionableRegression,
                    "cand_alone".to_string(),
                )
            } else if any_pass {
                (
                    "PASS".to_string(),
                    EffectClassification::ActionableImprovement,
                    "cand_riffty".to_string(),
                )
            } else if all_jitter {
                (
                    "INCONCLUSIVE".to_string(),
                    EffectClassification::SubThresholdJitter,
                    "tie_or_inconclusive".to_string(),
                )
            } else {
                (
                    "INCONCLUSIVE".to_string(),
                    EffectClassification::InconclusiveNoise,
                    "tie_or_inconclusive".to_string(),
                )
            }
        };

    let mut report = HeadToHeadReport {
        schema_version: CURRENT_SCHEMA_VERSION,
        case_id: case_id.to_string(),
        threshold_pct,
        primary_metric: primary_metric.map(str::to_string),
        shared_baseline_source: baseline_source.to_string(),
        cand_riffty_source: cand_riffty_source.to_string(),
        cand_alone_source: cand_alone_source.to_string(),
        metrics: entries,
        overall_verdict,
        overall_classification,
        overall_winner,
        report_sha256: String::new(),
    };

    let canonical_bytes = serde_json::to_vec(&report)
        .map_err(|e| format!("failed to serialize HeadToHeadReport for hashing: {e}"))?;
    report.report_sha256 = compute_sha256_hex(&canonical_bytes);

    Ok(report)
}

pub fn render_head_to_head_md(report: &HeadToHeadReport) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# `riffty-ab` Head-to-Head Report — `{}`\n\n",
        report.case_id
    ));
    md.push_str(&format!(
        "- **Overall Verdict:** `{}` (`{}`)\n",
        report.overall_verdict, report.overall_classification
    ));
    md.push_str(&format!(
        "- **Overall Winner:** `{}`\n",
        report.overall_winner
    ));
    md.push_str(&format!(
        "- **Actionable Threshold:** `{:.2}%`\n",
        report.threshold_pct
    ));
    md.push_str(&format!(
        "- **Shared Baseline:** `{}`\n- **Candidate Riffty:** `{}`\n- **Candidate Alone:** `{}`\n",
        report.shared_baseline_source, report.cand_riffty_source, report.cand_alone_source
    ));
    md.push_str(&format!(
        "- **Report SHA-256:** `{}`\n\n",
        report.report_sha256
    ));

    md.push_str(
        "## Direct Candidate Comparison (`cand_riffty` vs. `cand_alone` under Shared Baseline)\n\n",
    );
    md.push_str("| Metric | Baseline Med | Riffty Med | Alone Med | Riffty vs Base | Alone vs Base | Net Delta % | 95% CI (Riffty-Alone) | p-value | Classification | Verdict |\n");
    md.push_str("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n");

    for m in &report.metrics {
        md.push_str(&format!(
            "| `{}` | {:.3} | {:.3} | {:.3} | {:+.2}% | {:+.2}% | {:+.2}% | [{:+.3}, {:+.3}] | {:.4} | `{}` | `{}` |\n",
            m.metric_name,
            m.baseline_stats.median,
            m.cand_riffty_stats.median,
            m.cand_alone_stats.median,
            m.riffty_vs_baseline_delta_pct,
            m.alone_vs_baseline_delta_pct,
            m.net_delta_pct,
            m.ci95_low,
            m.ci95_high,
            m.p_value,
            m.classification,
            m.verdict
        ));
    }

    md
}

pub fn run_head_to_head(args: HeadToHeadArgs) -> Result<HeadToHeadReport, String> {
    let baseline_map = load_metric_series_map(&args.baseline)?;
    let cand_riffty_map = load_metric_series_map(&args.cand_riffty)?;
    let cand_alone_map = load_metric_series_map(&args.cand_alone)?;

    let baseline_source = args.baseline.display().to_string();
    let cand_riffty_source = args.cand_riffty.display().to_string();
    let cand_alone_source = args.cand_alone.display().to_string();
    let cfg = HeadToHeadConfig {
        case_id: &args.case_id,
        baseline_source: &baseline_source,
        cand_riffty_source: &cand_riffty_source,
        cand_alone_source: &cand_alone_source,
        primary_metric: args.primary_metric.as_deref(),
        threshold_pct: args.threshold_pct,
        higher_is_better_overrides: &args.higher_is_better,
    };
    let report = build_head_to_head_report(&cfg, &baseline_map, &cand_riffty_map, &cand_alone_map)?;

    let json_pretty = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize HeadToHeadReport: {e}"))?;
    let md = render_head_to_head_md(&report);

    if let Some(ref out_json) = args.out_json {
        if let Some(parent) = out_json.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        std::fs::write(out_json, format!("{json_pretty}\n"))
            .map_err(|e| format!("failed to write {}: {e}", out_json.display()))?;
    }

    if let Some(ref out_md) = args.out_md {
        if let Some(parent) = out_md.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        std::fs::write(out_md, &md)
            .map_err(|e| format!("failed to write {}: {e}", out_md.display()))?;
    }

    if args.out_json.is_none() && args.out_md.is_none() {
        println!("{json_pretty}");
    } else {
        println!(
            "HEAD-TO-HEAD: {} | verdict={} | classification={} | winner={} | sha256={}",
            report.case_id,
            report.overall_verdict,
            report.overall_classification,
            report.overall_winner,
            report.report_sha256
        );
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_to_head_eliminates_baseline_drift_and_classifies_jitter_vs_actionable() {
        let mut base = BTreeMap::new();
        base.insert(
            "latency_ms".to_string(),
            vec![100.0, 100.5, 99.5, 100.2, 99.8],
        );
        base.insert(
            "cpu_us".to_string(),
            vec![1000.0, 1005.0, 995.0, 1002.0, 998.0],
        );

        let mut cand_alone = BTreeMap::new();
        cand_alone.insert("latency_ms".to_string(), vec![90.0, 90.4, 89.6, 90.2, 89.8]);
        cand_alone.insert(
            "cpu_us".to_string(),
            vec![950.0, 952.0, 948.0, 951.0, 949.0],
        );

        // cand_riffty is ~11.1% faster than cand_alone on latency_ms (actionable improvement),
        // and only -0.6% different on cpu_us (sub-threshold jitter < 2%).
        let mut cand_riffty = BTreeMap::new();
        cand_riffty.insert("latency_ms".to_string(), vec![80.0, 80.3, 79.7, 80.1, 79.9]);
        cand_riffty.insert(
            "cpu_us".to_string(),
            vec![944.0, 946.0, 942.0, 945.0, 943.0],
        );

        let cfg = HeadToHeadConfig {
            case_id: "h2h-shared-base",
            baseline_source: "baseline.json",
            cand_riffty_source: "cand_riffty.json",
            cand_alone_source: "cand_alone.json",
            primary_metric: Some("latency_ms"),
            threshold_pct: 2.0,
            higher_is_better_overrides: &[],
        };
        let report = build_head_to_head_report(&cfg, &base, &cand_riffty, &cand_alone).unwrap();

        assert_eq!(report.overall_verdict, "PASS");
        assert_eq!(
            report.overall_classification,
            EffectClassification::ActionableImprovement
        );
        assert_eq!(report.overall_winner, "cand_riffty");
        assert_eq!(report.report_sha256.len(), 64);

        let cpu = report
            .metrics
            .iter()
            .find(|m| m.metric_name == "cpu_us")
            .unwrap();
        assert_eq!(cpu.classification, EffectClassification::SubThresholdJitter);
        assert_eq!(cpu.verdict, "INCONCLUSIVE");
        assert!(cpu.net_delta_pct.abs() < 2.0);

        let lat = report
            .metrics
            .iter()
            .find(|m| m.metric_name == "latency_ms")
            .unwrap();
        assert_eq!(lat.stat_method, "paired_t");
        assert_eq!(
            lat.classification,
            EffectClassification::ActionableImprovement
        );
        assert_eq!(lat.verdict, "PASS");
        assert!(lat.ci95_low < lat.ci95_high && lat.ci95_high < 0.0);
        assert!(lat.p_value < 0.001);
        // Shared baseline normalized delta: (80 - 90) / 100 * 100 = -10.0%
        assert!((lat.baseline_normalized_net_delta_pct - (-10.0)).abs() < 1e-6);
    }

    #[test]
    fn head_to_head_uses_welch_t_when_candidate_sample_counts_differ() {
        let mut base = BTreeMap::new();
        base.insert("latency_ms".to_string(), vec![100.0, 101.0, 99.0]);

        let mut cand_alone = BTreeMap::new();
        cand_alone.insert("latency_ms".to_string(), vec![95.0, 95.5, 94.5, 95.2, 94.8]);

        let mut cand_riffty = BTreeMap::new();
        cand_riffty.insert(
            "latency_ms".to_string(),
            vec![105.0, 105.5, 104.5, 105.2, 104.8, 105.1, 104.9],
        );

        let cfg = HeadToHeadConfig {
            case_id: "h2h-welch",
            baseline_source: "base.json",
            cand_riffty_source: "riffty.json",
            cand_alone_source: "alone.json",
            primary_metric: None,
            threshold_pct: 2.0,
            higher_is_better_overrides: &[],
        };
        let report = build_head_to_head_report(&cfg, &base, &cand_riffty, &cand_alone).unwrap();

        assert_eq!(report.metrics[0].stat_method, "welch_t");
        assert_eq!(
            report.metrics[0].classification,
            EffectClassification::ActionableRegression
        );
        assert_eq!(report.overall_verdict, "FAIL");
        assert_eq!(report.overall_winner, "cand_alone");
        assert!(report.metrics[0].ci95_low > 0.0);
        assert!(report.metrics[0].p_value < 0.001);
    }
}
