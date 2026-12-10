use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use riffty_ab_core::{
    CURRENT_SCHEMA_VERSION, DEFAULT_GUARD_NOISE_FLOOR_PCT, EffectClassification, PerfComparison,
    compute_perf_comparison, compute_sha256_hex, is_statistically_significant_improvement,
    is_statistically_significant_regression,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, clap::Args)]
pub struct CompareMetricsArgs {
    /// Path to input JSON containing multi-metric A/B samples
    #[arg(long)]
    pub input: PathBuf,

    /// Optional output path for structured `MultiMetricAbReport` JSON
    #[arg(long)]
    pub out_json: Option<PathBuf>,

    /// Optional output path for Markdown summary report
    #[arg(long)]
    pub out_md: Option<PathBuf>,

    /// Primary metric name that governs `VERIFIED_IMPROVED` (e.g. `latency_ms`)
    #[arg(long)]
    pub primary_metric: Option<String>,

    /// Comma-separated guard metrics that veto `VERIFIED_IMPROVED` only on statistically significant regression (e.g. `cpu_us,peak_memory_kib`)
    #[arg(long, value_delimiter = ',')]
    pub guard_metrics: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MetricSeriesInput {
    pub name: String,
    pub unit: String,
    pub higher_is_better: bool,
    pub samples_a: Vec<f64>,
    pub samples_b: Vec<f64>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct MultiMetricInput {
    pub case_id: String,
    pub execution_order: Vec<String>,
    pub window_secs: u64,
    #[serde(default)]
    pub warmup_secs: u64,
    pub metrics: Vec<MetricSeriesInput>,
    #[serde(default)]
    pub evidence_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_metric: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guard_metrics: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiMetricEntry {
    pub unit: String,
    pub comparison: PerfComparison,
    pub verdict: String,
    /// Lower bound of the 95% Student-t CI for paired differences (`B - A`).
    #[serde(default)]
    pub ci95_low: f64,
    /// Upper bound of the 95% Student-t CI for paired differences (`B - A`).
    #[serde(default)]
    pub ci95_high: f64,
    /// Deterministic two-sided Student-t p-value for paired differences (`B - A`).
    #[serde(default = "default_p_value")]
    pub p_value: f64,
    /// Classification distinguishing `< 2%` sub-threshold jitter from `>= 2%` actionable effect.
    #[serde(default)]
    pub classification: EffectClassification,
}

fn default_p_value() -> f64 {
    1.0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiMetricAbReport {
    pub schema_version: u32,
    pub case_id: String,
    pub execution_order: Vec<String>,
    pub window_secs: u64,
    pub warmup_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_metric: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guard_metrics: Vec<String>,
    pub metrics: Vec<MultiMetricEntry>,
    pub overall_verdict: String,
    pub evidence_hashes: BTreeMap<String, String>,
    pub report_sha256: String,
}

pub fn build_multi_metric_report(
    input: &MultiMetricInput,
    base_dir: Option<&Path>,
) -> Result<MultiMetricAbReport, String> {
    if input.metrics.is_empty() {
        return Err("compare-metrics input must contain at least one metric".to_string());
    }

    let mut entries = Vec::with_capacity(input.metrics.len());
    let mut improved_count = 0usize;
    let mut regressed_count = 0usize;

    for m in &input.metrics {
        let comparison = compute_perf_comparison(
            m.name.clone(),
            m.higher_is_better,
            0,
            m.samples_a.clone(),
            m.samples_b.clone(),
        )?;

        let median_regressed = if m.higher_is_better {
            comparison.stats_b.median < comparison.stats_a.median
        } else {
            comparison.stats_b.median > comparison.stats_a.median
        };
        let paired_losses = comparison
            .measured_pairs
            .saturating_sub(comparison.paired_wins);

        let verdict = if comparison.improved {
            improved_count += 1;
            "IMPROVED".to_string()
        } else if median_regressed && paired_losses * 2 > comparison.measured_pairs {
            regressed_count += 1;
            "REGRESSED".to_string()
        } else {
            "INCONCLUSIVE".to_string()
        };

        let ci95_low = comparison.ci95_low;
        let ci95_high = comparison.ci95_high;
        let p_value = comparison.p_value;
        let classification = comparison.classification;

        entries.push(MultiMetricEntry {
            unit: m.unit.clone(),
            comparison,
            verdict,
            ci95_low,
            ci95_high,
            p_value,
            classification,
        });
    }

    let overall_verdict = if let Some(ref primary_name) = input.primary_metric {
        let primary_entry = entries
            .iter()
            .find(|e| e.comparison.metric_name == *primary_name)
            .ok_or_else(|| format!("primary metric '{primary_name}' not found in input metrics"))?;

        let guard_names: Vec<String> = if !input.guard_metrics.is_empty() {
            for gm in &input.guard_metrics {
                if !entries.iter().any(|e| e.comparison.metric_name == *gm) {
                    return Err(format!("guard metric '{gm}' not found in input metrics"));
                }
            }
            input.guard_metrics.clone()
        } else {
            entries
                .iter()
                .filter(|e| e.comparison.metric_name != *primary_name)
                .map(|e| e.comparison.metric_name.clone())
                .collect()
        };

        if is_statistically_significant_improvement(&primary_entry.comparison) {
            let any_guard_regressed = entries.iter().any(|e| {
                guard_names.contains(&e.comparison.metric_name)
                    && is_statistically_significant_regression(
                        &e.comparison,
                        DEFAULT_GUARD_NOISE_FLOOR_PCT,
                    )
            });
            if any_guard_regressed {
                "MIXED".to_string()
            } else {
                "VERIFIED_IMPROVED".to_string()
            }
        } else if primary_entry.verdict == "REGRESSED"
            || is_statistically_significant_regression(&primary_entry.comparison, 0.0)
        {
            "REGRESSED".to_string()
        } else {
            "INCONCLUSIVE".to_string()
        }
    } else if regressed_count > 0 && improved_count == 0 {
        "REGRESSED".to_string()
    } else if improved_count == entries.len() {
        "VERIFIED_IMPROVED".to_string()
    } else if improved_count > 0 && regressed_count == 0 {
        "PARTIALLY_IMPROVED".to_string()
    } else if improved_count > 0 && regressed_count > 0 {
        "MIXED".to_string()
    } else {
        "INCONCLUSIVE".to_string()
    };

    let mut evidence_hashes = BTreeMap::new();
    for ev in &input.evidence_files {
        let path = PathBuf::from(ev);
        let resolved = if path.is_absolute() || path.exists() {
            path
        } else if let Some(dir) = base_dir {
            dir.join(ev)
        } else {
            path
        };
        let bytes = std::fs::read(&resolved).map_err(|e| {
            format!(
                "failed to read evidence file '{}' (resolved '{}'): {e}",
                ev,
                resolved.display()
            )
        })?;
        evidence_hashes.insert(ev.clone(), compute_sha256_hex(&bytes));
    }

    let mut report = MultiMetricAbReport {
        schema_version: CURRENT_SCHEMA_VERSION,
        case_id: input.case_id.clone(),
        execution_order: input.execution_order.clone(),
        window_secs: input.window_secs,
        warmup_secs: input.warmup_secs,
        primary_metric: input.primary_metric.clone(),
        guard_metrics: input.guard_metrics.clone(),
        metrics: entries,
        overall_verdict,
        evidence_hashes,
        report_sha256: String::new(),
    };

    let canonical_bytes = serde_json::to_vec(&report)
        .map_err(|e| format!("failed to serialize canonical report for hashing: {e}"))?;
    report.report_sha256 = compute_sha256_hex(&canonical_bytes);

    Ok(report)
}

pub fn render_multi_metric_md(report: &MultiMetricAbReport) -> String {
    let mut md = String::new();
    md.push_str(&format!(
        "# `riffty-ab` Multi-Metric A/B Report — `{}`\n\n",
        report.case_id
    ));
    md.push_str(&format!(
        "- **Overall Verdict:** `{}`\n",
        report.overall_verdict
    ));
    if let Some(ref primary) = report.primary_metric {
        md.push_str(&format!("- **Primary Metric:** `{primary}`\n"));
        if !report.guard_metrics.is_empty() {
            md.push_str(&format!(
                "- **Guard Metrics:** `{}`\n",
                report.guard_metrics.join(", ")
            ));
        }
    }
    md.push_str(&format!(
        "- **Execution Order:** `{}`\n",
        report.execution_order.join(", ")
    ));
    md.push_str(&format!(
        "- **Window / Warmup:** `{}s` / `{}s`\n",
        report.window_secs, report.warmup_secs
    ));
    md.push_str(&format!(
        "- **Report SHA-256:** `{}`\n\n",
        report.report_sha256
    ));

    md.push_str("## Per-Metric Comparison (Baseline A vs. Fixed B)\n\n");
    md.push_str("| Metric | Unit | Baseline Median | Fixed Median | Baseline Mean ± 95% CI | Fixed Mean ± 95% CI | Baseline p95 / p99 / max | Fixed p95 / p99 / max | Delta % | Delta 95% CI (B-A) | p-value | Classification | Paired Wins | Verdict |\n");
    md.push_str("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |\n");

    for entry in &report.metrics {
        let c = &entry.comparison;
        let a = &c.stats_a;
        let b = &c.stats_b;
        md.push_str(&format!(
            "| `{}` | `{}` | {:.3} | {:.3} | {:.3} ± {:.3} | {:.3} ± {:.3} | {:.3} / {:.3} / {:.3} | {:.3} / {:.3} / {:.3} | {:+.2}% | [{:+.3}, {:+.3}] | {:.4} | `{}` | {}/{} | `{}` |\n",
            c.metric_name,
            entry.unit,
            a.median,
            b.median,
            a.mean,
            a.ci95_half_width,
            b.mean,
            b.ci95_half_width,
            a.p95,
            a.p99,
            a.max,
            b.p95,
            b.p99,
            b.max,
            c.delta_pct,
            entry.ci95_low,
            entry.ci95_high,
            entry.p_value,
            entry.classification,
            c.paired_wins,
            c.measured_pairs,
            entry.verdict
        ));
    }

    if let Some(first) = report.metrics.first()
        && first.comparison.measured_pairs <= 20
    {
        md.push_str(&format!(
            "\n> **Statistical Note (`n = {}` repetitions):** Outer-repetition `p95`/`p99` use nearest-rank order statistics (`ceil(p * n)`), which collapse to `max` when `n <= 20`. Request-level `p95`/`p99` latencies are reported directly as their own per-repetition metric rows above. In JSON output, `stddev` is population standard deviation (`/ n`), while `95% CI` uses unbiased sample standard deviation (`/ (n - 1)`) with exact Student-t critical value (`df = n - 1`).\n",
            first.comparison.measured_pairs
        ));
    }

    if !report.evidence_hashes.is_empty() {
        md.push_str("\n## Evidence File SHA-256 Attestation\n\n");
        md.push_str("| File | SHA-256 |\n");
        md.push_str("| :--- | :--- |\n");
        for (file, sha) in &report.evidence_hashes {
            md.push_str(&format!("| `{file}` | `{sha}` |\n"));
        }
    }

    md
}

pub fn run_compare_metrics(args: CompareMetricsArgs) -> Result<MultiMetricAbReport, String> {
    let raw = std::fs::read_to_string(&args.input)
        .map_err(|e| format!("failed to read {}: {e}", args.input.display()))?;
    let mut input: MultiMetricInput = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", args.input.display()))?;

    if args.primary_metric.is_some() {
        input.primary_metric = args.primary_metric;
    }
    if !args.guard_metrics.is_empty() {
        input.guard_metrics = args.guard_metrics;
    }

    let report = build_multi_metric_report(&input, args.input.parent())?;
    let json_pretty = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize MultiMetricAbReport: {e}"))?;
    let md = render_multi_metric_md(&report);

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
            "COMPARE-METRICS: {} | verdict={} | metrics={} | sha256={}",
            report.case_id,
            report.overall_verdict,
            report.metrics.len(),
            report.report_sha256
        );
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_metrics_produces_valid_json_markdown_and_deterministic_sha256() {
        let tmp = std::env::temp_dir().join(format!(
            "riffty-ab-compare-metrics-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let evidence_path = tmp.join("prom_snapshot.json");
        std::fs::write(&evidence_path, r#"{"status":"success"}"#).unwrap();

        let input_path = tmp.join("metrics_input.json");
        let input_json = serde_json::json!({
            "case_id": "k8s-spring-petclinic-cpu",
            "execution_order": ["AB", "BA", "AB", "BA", "AB"],
            "window_secs": 120,
            "warmup_secs": 30,
            "metrics": [
                {
                    "name": "cpu_core_seconds",
                    "unit": "core-s",
                    "higher_is_better": false,
                    "samples_a": [120.0, 122.0, 118.0, 121.0, 119.0],
                    "samples_b": [72.0, 74.0, 70.0, 73.0, 71.0]
                },
                {
                    "name": "throughput",
                    "unit": "rps",
                    "higher_is_better": true,
                    "samples_a": [1000.0, 1020.0, 990.0, 1010.0, 1005.0],
                    "samples_b": [1500.0, 1520.0, 1480.0, 1510.0, 1495.0]
                }
            ],
            "evidence_files": ["prom_snapshot.json"]
        });
        std::fs::write(
            &input_path,
            serde_json::to_string_pretty(&input_json).unwrap(),
        )
        .unwrap();

        let out_json_1 = tmp.join("out1/report.json");
        let out_md_1 = tmp.join("out1/REPORT.md");
        let report_1 = run_compare_metrics(CompareMetricsArgs {
            input: input_path.clone(),
            out_json: Some(out_json_1.clone()),
            out_md: Some(out_md_1.clone()),
            primary_metric: None,
            guard_metrics: Vec::new(),
        })
        .unwrap();

        let out_json_2 = tmp.join("out2/report.json");
        let out_md_2 = tmp.join("out2/REPORT.md");
        let report_2 = run_compare_metrics(CompareMetricsArgs {
            input: input_path,
            out_json: Some(out_json_2),
            out_md: Some(out_md_2),
            primary_metric: None,
            guard_metrics: Vec::new(),
        })
        .unwrap();

        // Deterministic SHA-256 across repeated runs
        assert_eq!(report_1.report_sha256.len(), 64);
        assert_eq!(report_1.report_sha256, report_2.report_sha256);
        assert_eq!(report_1.overall_verdict, "VERIFIED_IMPROVED");
        assert_eq!(report_1.evidence_hashes.len(), 1);
        assert_eq!(
            report_1.evidence_hashes["prom_snapshot.json"],
            compute_sha256_hex(br#"{"status":"success"}"#)
        );

        // JSON file parses cleanly back into MultiMetricAbReport
        let parsed_json: MultiMetricAbReport =
            serde_json::from_str(&std::fs::read_to_string(&out_json_1).unwrap()).unwrap();
        assert_eq!(parsed_json.case_id, report_1.case_id);
        assert_eq!(parsed_json.report_sha256, report_1.report_sha256);
        assert_eq!(parsed_json.overall_verdict, report_1.overall_verdict);
        assert_eq!(parsed_json.evidence_hashes, report_1.evidence_hashes);
        assert_eq!(parsed_json.metrics.len(), 2);
        assert!(
            (parsed_json.metrics[0].comparison.stats_a.ci95_half_width
                - report_1.metrics[0].comparison.stats_a.ci95_half_width)
                .abs()
                < 1e-12
        );
        assert!(parsed_json.metrics[0].comparison.stats_a.ci95_half_width > 0.0);
        assert_eq!(parsed_json.metrics[0].comparison.stats_a.p99, 122.0);
        assert_eq!(parsed_json.metrics[0].comparison.stats_a.max, 122.0);

        // Markdown contains key sections and columns
        let md = std::fs::read_to_string(&out_md_1).unwrap();
        assert!(md.contains("k8s-spring-petclinic-cpu"));
        assert!(md.contains("AB, BA, AB, BA, AB"));
        assert!(md.contains("VERIFIED_IMPROVED"));
        assert!(md.contains(&report_1.report_sha256));
        assert!(md.contains("cpu_core_seconds"));
        assert!(md.contains("throughput"));
        assert!(md.contains("±"));
        assert!(md.contains("5/5"));
        assert!(md.contains("prom_snapshot.json"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rsi_p0_06_primary_and_guard_metrics_eliminate_rss_jitter_veto_but_catch_real_regression() {
        // 1. Primary latency_ms improves significantly; peak_memory_kib has +-5-53% RSS jitter -> VERIFIED_IMPROVED
        let jitter_input = MultiMetricInput {
            case_id: "rsi-p0-06-jitter".to_string(),
            execution_order: vec![
                "AB".into(),
                "BA".into(),
                "AB".into(),
                "BA".into(),
                "AB".into(),
            ],
            window_secs: 10,
            warmup_secs: 1,
            metrics: vec![
                MetricSeriesInput {
                    name: "latency_ms".to_string(),
                    unit: "ms".to_string(),
                    higher_is_better: false,
                    samples_a: vec![100.0, 102.0, 98.0, 101.0, 99.0],
                    samples_b: vec![70.0, 71.0, 69.0, 70.5, 69.5],
                },
                MetricSeriesInput {
                    name: "cpu_us".to_string(),
                    unit: "us".to_string(),
                    higher_is_better: false,
                    samples_a: vec![95000.0, 96000.0, 94000.0, 95500.0, 94500.0],
                    samples_b: vec![68000.0, 69000.0, 67000.0, 68500.0, 67500.0],
                },
                MetricSeriesInput {
                    name: "peak_memory_kib".to_string(),
                    unit: "KiB".to_string(),
                    higher_is_better: false,
                    samples_a: vec![40000.0, 42000.0, 39000.0, 45000.0, 41000.0],
                    samples_b: vec![41500.0, 38500.0, 59000.0, 43000.0, 41200.0],
                },
            ],
            evidence_files: Vec::new(),
            primary_metric: Some("latency_ms".to_string()),
            guard_metrics: vec!["cpu_us".to_string(), "peak_memory_kib".to_string()],
        };

        let report_ok = build_multi_metric_report(&jitter_input, None).unwrap();
        assert_eq!(report_ok.overall_verdict, "VERIFIED_IMPROVED");
        assert_eq!(report_ok.primary_metric.as_deref(), Some("latency_ms"));
        assert_eq!(
            report_ok.guard_metrics,
            vec!["cpu_us".to_string(), "peak_memory_kib".to_string()]
        );

        // 2. Primary latency_ms improves significantly, but peak_memory_kib has a REAL +15% regression -> MIXED (vetoed!)
        let mut real_reg_input = jitter_input.clone();
        real_reg_input.case_id = "rsi-p0-06-real-mem-regression".to_string();
        real_reg_input.metrics[2].samples_a = vec![40000.0, 40100.0, 39900.0, 40050.0, 39950.0];
        real_reg_input.metrics[2].samples_b = vec![46000.0, 46200.0, 45800.0, 46100.0, 45900.0];

        let report_veto = build_multi_metric_report(&real_reg_input, None).unwrap();
        assert_eq!(report_veto.overall_verdict, "MIXED");

        // 3. Unknown primary metric -> fails closed with clear error
        let mut bad_primary = jitter_input;
        bad_primary.primary_metric = Some("nonexistent_metric".to_string());
        assert!(build_multi_metric_report(&bad_primary, None).is_err());
    }

    #[test]
    fn q02_compare_metrics_exports_ci95_p_value_and_jitter_vs_actionable_classification() {
        let input = MultiMetricInput {
            case_id: "q02-ci95-classification".to_string(),
            execution_order: vec![
                "AB".into(),
                "BA".into(),
                "AB".into(),
                "BA".into(),
                "AB".into(),
            ],
            window_secs: 30,
            warmup_secs: 5,
            metrics: vec![
                // -15% actionable improvement
                MetricSeriesInput {
                    name: "latency_ms".to_string(),
                    unit: "ms".to_string(),
                    higher_is_better: false,
                    samples_a: vec![100.0, 100.5, 99.5, 100.2, 99.8],
                    samples_b: vec![85.0, 85.4, 84.6, 85.1, 84.9],
                },
                // -0.8% sub-threshold jitter (< 2%)
                MetricSeriesInput {
                    name: "cpu_us".to_string(),
                    unit: "us".to_string(),
                    higher_is_better: false,
                    samples_a: vec![1000.0, 1002.0, 998.0, 1001.0, 999.0],
                    samples_b: vec![992.0, 994.0, 990.0, 993.0, 991.0],
                },
                // +12% actionable regression
                MetricSeriesInput {
                    name: "peak_memory_kib".to_string(),
                    unit: "KiB".to_string(),
                    higher_is_better: false,
                    samples_a: vec![500.0, 502.0, 498.0, 501.0, 499.0],
                    samples_b: vec![560.0, 562.0, 558.0, 561.0, 559.0],
                },
            ],
            evidence_files: Vec::new(),
            primary_metric: None,
            guard_metrics: Vec::new(),
        };

        let report = build_multi_metric_report(&input, None).unwrap();
        let json_val: serde_json::Value = serde_json::to_value(&report).unwrap();

        let lat = &json_val["metrics"][0];
        assert!(lat["ci95_low"].as_f64().unwrap() < lat["ci95_high"].as_f64().unwrap());
        assert!(lat["ci95_high"].as_f64().unwrap() < 0.0);
        assert!(lat["p_value"].as_f64().unwrap() < 0.001);
        assert_eq!(lat["classification"], "ACTIONABLE_IMPROVEMENT");

        let cpu = &json_val["metrics"][1];
        assert!(cpu["ci95_low"].is_f64() && cpu["ci95_high"].is_f64() && cpu["p_value"].is_f64());
        assert_eq!(cpu["classification"], "SUB_THRESHOLD_JITTER");

        let mem = &json_val["metrics"][2];
        assert!(mem["ci95_low"].as_f64().unwrap() > 0.0);
        assert!(mem["p_value"].as_f64().unwrap() < 0.001);
        assert_eq!(mem["classification"], "ACTIONABLE_REGRESSION");
    }
}
