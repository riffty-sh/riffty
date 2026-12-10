use std::fmt;

use serde::{Deserialize, Serialize};

/// Classification distinguishing sub-threshold jitter (`< 2%` delta) from statistically
/// significant actionable improvements or regressions (`>= 2%` delta).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectClassification {
    /// Absolute relative delta is below the actionable threshold (`< 2.0%` by default).
    #[default]
    SubThresholdJitter,
    /// Relative delta meets/exceeds the threshold in the desired direction with 95% CI excluding zero and `p_value < 0.05`.
    ActionableImprovement,
    /// Relative delta meets/exceeds the threshold in the undesired direction with 95% CI excluding zero and `p_value < 0.05`.
    ActionableRegression,
    /// Relative delta meets/exceeds the threshold but lacks statistical significance (95% CI crosses zero or `p_value >= 0.05`).
    InconclusiveNoise,
}

impl fmt::Display for EffectClassification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::SubThresholdJitter => "SUB_THRESHOLD_JITTER",
            Self::ActionableImprovement => "ACTIONABLE_IMPROVEMENT",
            Self::ActionableRegression => "ACTIONABLE_REGRESSION",
            Self::InconclusiveNoise => "INCONCLUSIVE_NOISE",
        };
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SampleStats {
    pub n: usize,
    pub min: f64,
    pub median: f64,
    pub mean: f64,
    /// Empirical 95th percentile (`ceil(0.95 * n)`-th order statistic; equals `max` when `n <= 20`).
    pub p95: f64,
    /// Empirical 99th percentile (`ceil(0.99 * n)`-th order statistic; equals `max` when `n <= 100`).
    pub p99: f64,
    pub max: f64,
    /// Population standard deviation (denominator `n`).
    pub stddev: f64,
    /// Half-width of the 95% Student-t confidence interval using unbiased sample standard deviation (`n - 1`).
    pub ci95_half_width: f64,
    /// Lower bound of the 95% Student-t confidence interval (`mean - ci95_half_width`).
    #[serde(default)]
    pub ci95_low: f64,
    /// Upper bound of the 95% Student-t confidence interval (`mean + ci95_half_width`).
    #[serde(default)]
    pub ci95_high: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfComparison {
    pub metric_name: String,
    pub higher_is_better: bool,
    pub warmup_runs: usize,
    pub measured_pairs: usize,
    pub samples_a: Vec<f64>,
    pub samples_b: Vec<f64>,
    pub stats_a: SampleStats,
    pub stats_b: SampleStats,
    /// Percentage change of median B relative to median A: `((median_b - median_a) / median_a) * 100.0`.
    pub delta_pct: f64,
    /// Number of interleaved pairs where Variant B outperformed Variant A.
    pub paired_wins: usize,
    /// True when median improved in the desired direction and B won strictly more than half of pairs.
    pub improved: bool,
    /// Lower bound of the 95% Student-t confidence interval for the paired difference (`B - A`).
    #[serde(default)]
    pub ci95_low: f64,
    /// Upper bound of the 95% Student-t confidence interval for the paired difference (`B - A`).
    #[serde(default)]
    pub ci95_high: f64,
    /// Deterministic two-sided paired Student-t p-value for the null hypothesis `mean(B - A) == 0`.
    #[serde(default = "default_p_value")]
    pub p_value: f64,
    /// Classification distinguishing sub-threshold jitter (`< 2%`) from actionable improvement/regression (`>= 2%`).
    #[serde(default)]
    pub classification: EffectClassification,
}

fn default_p_value() -> f64 {
    1.0
}

fn student_t_95(n: usize) -> f64 {
    match n {
        0 | 1 => 0.0,
        2 => 12.706,
        3 => 4.303,
        4 => 3.182,
        5 => 2.776,
        6 => 2.571,
        7 => 2.447,
        8 => 2.365,
        9 => 2.306,
        10 => 2.262,
        _ => 1.96,
    }
}

pub fn compute_stats(samples: &[f64]) -> Result<SampleStats, String> {
    if samples.is_empty() {
        return Err("cannot compute stats on empty sample set".to_string());
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));

    let n = sorted.len();
    let min = sorted[0];
    let max = sorted[n - 1];
    let median = if n % 2 == 0 {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    } else {
        sorted[n / 2]
    };

    let mean = sorted.iter().sum::<f64>() / (n as f64);
    let sum_sq_diff: f64 = sorted
        .iter()
        .map(|x| {
            let d = x - mean;
            d * d
        })
        .sum();
    let variance = sum_sq_diff / (n as f64);
    let stddev = variance.sqrt();

    let ci95_half_width = if n > 1 {
        let sample_stddev = (sum_sq_diff / ((n - 1) as f64)).sqrt();
        student_t_95(n) * sample_stddev / (n as f64).sqrt()
    } else {
        0.0
    };

    let p95_idx = ((n as f64) * 0.95).ceil() as usize;
    let p95 = sorted[p95_idx.saturating_sub(1).min(n - 1)];

    let p99_idx = ((n as f64) * 0.99).ceil() as usize;
    let p99 = sorted[p99_idx.saturating_sub(1).min(n - 1)];

    let ci95_low = mean - ci95_half_width;
    let ci95_high = mean + ci95_half_width;

    Ok(SampleStats {
        n,
        min,
        median,
        mean,
        p95,
        p99,
        max,
        stddev,
        ci95_half_width,
        ci95_low,
        ci95_high,
    })
}

/// Lanczos approximation for `ln(Gamma(z))` (pure Rust, ~15-digit accuracy).
fn ln_gamma(z: f64) -> f64 {
    const COEFFS: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if z < 0.5 {
        let pi = std::f64::consts::PI;
        return pi.ln() - (pi * z).sin().ln() - ln_gamma(1.0 - z);
    }
    let z = z - 1.0;
    let mut x = COEFFS[0];
    for (i, &c) in COEFFS.iter().enumerate().skip(1) {
        x += c / (z + i as f64);
    }
    let t = z + 7.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (z + 0.5) * t.ln() - t + x.ln()
}

/// Modified Lentz continued fraction for the regularized incomplete beta function `I_x(a, b)`.
fn beta_cf(x: f64, a: f64, b: f64) -> f64 {
    const MAX_ITER: usize = 200;
    const EPS: f64 = 3.0e-12;
    const FPMIN: f64 = 1.0e-30;

    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=MAX_ITER {
        let mf = m as f64;
        let m2 = 2.0 * mf;

        let aa = mf * (b - mf) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;

        let aa = -(a + mf) * (qab + mf) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let del = d * c;
        h *= del;
        if (del - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

/// Regularized incomplete beta function `I_x(a, b)` for `0 <= x <= 1`, `a > 0`, `b > 0`.
fn reg_incomplete_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_bt = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let bt = ln_bt.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        (bt * beta_cf(x, a, b) / a).clamp(0.0, 1.0)
    } else {
        (1.0 - bt * beta_cf(1.0 - x, b, a) / b).clamp(0.0, 1.0)
    }
}

/// Deterministic two-sided Student-t p-value for `|t|` with `df > 0` degrees of freedom:
/// `p = I_{df / (df + t^2)}(df / 2, 1/2)`.
pub fn student_t_two_sided_p_value(t_abs: f64, df: f64) -> f64 {
    if !t_abs.is_finite() {
        return 0.0;
    }
    if df <= 0.0 || !df.is_finite() {
        return 1.0;
    }
    if t_abs <= 0.0 {
        return 1.0;
    }
    let x = df / (df + t_abs * t_abs);
    reg_incomplete_beta(x, df / 2.0, 0.5).clamp(0.0, 1.0)
}

/// Computes the 95% Student-t confidence interval `(ci95_low, ci95_high)` and two-sided
/// `p_value` for paired differences `d_i = samples_b[i] - samples_a[i]`.
pub fn paired_diff_ci95_and_p_value(samples_a: &[f64], samples_b: &[f64]) -> (f64, f64, f64) {
    let n = samples_a.len().min(samples_b.len());
    if n == 0 {
        return (0.0, 0.0, 1.0);
    }
    let diffs: Vec<f64> = samples_a
        .iter()
        .zip(samples_b.iter())
        .map(|(a, b)| b - a)
        .collect();
    let mean_diff = diffs.iter().sum::<f64>() / (n as f64);
    if n == 1 {
        return (mean_diff, mean_diff, 1.0);
    }
    let sum_sq: f64 = diffs
        .iter()
        .map(|d| {
            let delta = d - mean_diff;
            delta * delta
        })
        .sum();
    let sample_var = sum_sq / ((n - 1) as f64);
    let se = (sample_var / (n as f64)).sqrt();
    if se <= 1e-15 {
        let p_value = if mean_diff.abs() <= 1e-15 { 1.0 } else { 0.0 };
        return (mean_diff, mean_diff, p_value);
    }
    let half_width = student_t_95(n) * se;
    let t_abs = (mean_diff / se).abs();
    let p_value = student_t_two_sided_p_value(t_abs, (n - 1) as f64);
    (mean_diff - half_width, mean_diff + half_width, p_value)
}

/// Computes Welch's two-sample 95% Student-t confidence interval `(ci95_low, ci95_high)` and
/// two-sided `p_value` for `mean(samples_b) - mean(samples_a)` with Welch-Satterthwaite `df`.
/// Supports unequal sample sizes.
pub fn welch_diff_ci95_and_p_value(
    samples_a: &[f64],
    samples_b: &[f64],
) -> Result<(f64, f64, f64), String> {
    if samples_a.is_empty() || samples_b.is_empty() {
        return Err("cannot compute Welch t-test on empty sample set".to_string());
    }
    let na = samples_a.len() as f64;
    let nb = samples_b.len() as f64;
    let mean_a = samples_a.iter().sum::<f64>() / na;
    let mean_b = samples_b.iter().sum::<f64>() / nb;
    let mean_diff = mean_b - mean_a;

    if samples_a.len() == 1 || samples_b.len() == 1 {
        return Ok((mean_diff, mean_diff, 1.0));
    }

    let var_a = samples_a
        .iter()
        .map(|x| {
            let d = x - mean_a;
            d * d
        })
        .sum::<f64>()
        / (na - 1.0);
    let var_b = samples_b
        .iter()
        .map(|x| {
            let d = x - mean_b;
            d * d
        })
        .sum::<f64>()
        / (nb - 1.0);

    let se_a2 = var_a / na;
    let se_b2 = var_b / nb;
    let se2 = se_a2 + se_b2;
    let se = se2.sqrt();
    if se <= 1e-15 {
        let p_value = if mean_diff.abs() <= 1e-15 { 1.0 } else { 0.0 };
        return Ok((mean_diff, mean_diff, p_value));
    }

    let denom = (se_a2 * se_a2) / (na - 1.0) + (se_b2 * se_b2) / (nb - 1.0);
    let df = if denom > 0.0 {
        (se2 * se2) / denom
    } else {
        (na + nb - 2.0).max(1.0)
    };
    let eff_n = (df.floor() as usize).saturating_add(1).max(2);
    let half_width = student_t_95(eff_n) * se;
    let t_abs = (mean_diff / se).abs();
    let p_value = student_t_two_sided_p_value(t_abs, df);
    Ok((mean_diff - half_width, mean_diff + half_width, p_value))
}

/// Classifies an observed relative delta (`delta_pct`) and 95% CI / p-value into
/// `SUB_THRESHOLD_JITTER` (`|delta_pct| < threshold_pct`), `ACTIONABLE_IMPROVEMENT`,
/// `ACTIONABLE_REGRESSION`, or `INCONCLUSIVE_NOISE`.
pub fn classify_effect(
    delta_pct: f64,
    higher_is_better: bool,
    ci95_low: f64,
    ci95_high: f64,
    p_value: f64,
    threshold_pct: f64,
) -> EffectClassification {
    if delta_pct.abs() < threshold_pct {
        return EffectClassification::SubThresholdJitter;
    }

    let improved_dir = if higher_is_better {
        delta_pct > 0.0
    } else {
        delta_pct < 0.0
    };

    if improved_dir {
        let ci_excludes_zero = if higher_is_better {
            ci95_low > 0.0
        } else {
            ci95_high < 0.0
        };
        if ci_excludes_zero && p_value < 0.05 {
            EffectClassification::ActionableImprovement
        } else {
            EffectClassification::InconclusiveNoise
        }
    } else {
        let ci_excludes_zero = if higher_is_better {
            ci95_high < 0.0
        } else {
            ci95_low > 0.0
        };
        if ci_excludes_zero && p_value < 0.05 {
            EffectClassification::ActionableRegression
        } else {
            EffectClassification::InconclusiveNoise
        }
    }
}

pub fn compute_perf_comparison(
    metric_name: String,
    higher_is_better: bool,
    warmup_runs: usize,
    samples_a: Vec<f64>,
    samples_b: Vec<f64>,
) -> Result<PerfComparison, String> {
    if samples_a.is_empty() || samples_a.len() != samples_b.len() {
        return Err(format!(
            "interleaved samples must be non-empty and equal length (got A={}, B={})",
            samples_a.len(),
            samples_b.len()
        ));
    }

    let stats_a = compute_stats(&samples_a)?;
    let stats_b = compute_stats(&samples_b)?;

    let delta_pct = if stats_a.median.abs() < f64::EPSILON {
        0.0
    } else {
        ((stats_b.median - stats_a.median) / stats_a.median) * 100.0
    };

    let paired_wins = samples_a
        .iter()
        .zip(samples_b.iter())
        .filter(|(a, b)| if higher_is_better { b > a } else { b < a })
        .count();

    let median_improved = if higher_is_better {
        stats_b.median > stats_a.median
    } else {
        stats_b.median < stats_a.median
    };
    let improved = median_improved && paired_wins * 2 > samples_a.len();

    let (ci95_low, ci95_high, p_value) = paired_diff_ci95_and_p_value(&samples_a, &samples_b);
    let classification = classify_effect(
        delta_pct,
        higher_is_better,
        ci95_low,
        ci95_high,
        p_value,
        DEFAULT_GUARD_NOISE_FLOOR_PCT,
    );

    Ok(PerfComparison {
        metric_name,
        higher_is_better,
        warmup_runs,
        measured_pairs: samples_a.len(),
        samples_a,
        samples_b,
        stats_a,
        stats_b,
        delta_pct,
        paired_wins,
        improved,
        ci95_low,
        ci95_high,
        p_value,
        classification,
    })
}

/// Default minimum relative regression percentage required before a guard metric
/// regression is considered above the noise floor.
pub const DEFAULT_GUARD_NOISE_FLOOR_PCT: f64 = 2.0;

/// Returns true when `comparison` exhibits a statistically significant improvement:
/// median improved in the desired direction, strictly more than half of interleaved pairs won,
/// and the 95% Student-t confidence interval of paired improvements strictly excludes zero.
pub fn is_statistically_significant_improvement(comparison: &PerfComparison) -> bool {
    if !comparison.improved || comparison.samples_a.is_empty() {
        return false;
    }
    let imp_diffs: Vec<f64> = comparison
        .samples_a
        .iter()
        .zip(comparison.samples_b.iter())
        .map(|(a, b)| {
            if comparison.higher_is_better {
                b - a
            } else {
                a - b
            }
        })
        .collect();
    let Ok(diff_stats) = compute_stats(&imp_diffs) else {
        return false;
    };
    if diff_stats.n == 1 {
        return diff_stats.mean > 0.0;
    }
    (diff_stats.mean - diff_stats.ci95_half_width) > 0.0
}

/// Returns true when `comparison` exhibits a statistically significant regression above
/// `noise_floor_pct` (e.g. `DEFAULT_GUARD_NOISE_FLOOR_PCT` = 2.0%):
/// median regressed in the undesired direction, strictly more than half of interleaved pairs lost,
/// relative median regression exceeds `noise_floor_pct`, and the 95% Student-t confidence interval
/// of paired regressions strictly excludes zero.
///
/// This eliminates false vetoes from high-variance RSS jitter (±5–53%) while reliably catching
/// genuine memory or CPU regressions.
pub fn is_statistically_significant_regression(
    comparison: &PerfComparison,
    noise_floor_pct: f64,
) -> bool {
    if comparison.samples_a.is_empty() {
        return false;
    }
    let median_regressed = if comparison.higher_is_better {
        comparison.stats_b.median < comparison.stats_a.median
    } else {
        comparison.stats_b.median > comparison.stats_a.median
    };
    if !median_regressed {
        return false;
    }
    let paired_losses = comparison
        .samples_a
        .iter()
        .zip(comparison.samples_b.iter())
        .filter(|(a, b)| {
            if comparison.higher_is_better {
                b < a
            } else {
                b > a
            }
        })
        .count();
    if paired_losses * 2 <= comparison.measured_pairs {
        return false;
    }
    if comparison.delta_pct.abs() < noise_floor_pct {
        return false;
    }
    let reg_diffs: Vec<f64> = comparison
        .samples_a
        .iter()
        .zip(comparison.samples_b.iter())
        .map(|(a, b)| {
            if comparison.higher_is_better {
                a - b
            } else {
                b - a
            }
        })
        .collect();
    let Ok(diff_stats) = compute_stats(&reg_diffs) else {
        return false;
    };
    if diff_stats.n == 1 {
        return diff_stats.mean > 0.0;
    }
    (diff_stats.mean - diff_stats.ci95_half_width) > 0.0
}

/// Extracts a numeric metric from stdout via JSON key or prefix/label pattern,
/// falling back to wall-clock `duration_ms` when neither extractor is configured.
pub fn extract_metric_value(
    stdout: &str,
    fallback_duration_ms: u64,
    metric_prefix_pattern: Option<&str>,
    metric_json_key: Option<&str>,
) -> Result<f64, String> {
    if let Some(json_key) = metric_json_key
        && !json_key.trim().is_empty()
    {
        for line in stdout.lines().rev() {
            let trimmed = line.trim();
            if trimmed.starts_with('{')
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
                && let Some(num) = lookup_json_number(&val, json_key)
            {
                return Ok(num);
            }
        }
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(stdout)
            && let Some(num) = lookup_json_number(&val, json_key)
        {
            return Ok(num);
        }
        return Err(format!(
            "failed to extract JSON numeric key '{json_key}' from perf stdout"
        ));
    }

    if let Some(pattern) = metric_prefix_pattern
        && !pattern.trim().is_empty()
    {
        // Support literal prefix like "ops/s:" or regex-like "ops/s:\\s*([0-9.]+)"
        let anchor = pattern.split(['(', '\\']).next().unwrap_or(pattern).trim();
        for line in stdout.lines() {
            if let Some(idx) = line.find(anchor) {
                let after = &line[idx + anchor.len()..];
                if let Some(num) = parse_first_f64(after) {
                    return Ok(num);
                }
            }
        }
        return Err(format!(
            "failed to extract numeric metric matching '{pattern}' from perf stdout"
        ));
    }

    Ok(fallback_duration_ms as f64)
}

fn lookup_json_number(val: &serde_json::Value, dotted_key: &str) -> Option<f64> {
    let mut cur = val;
    for part in dotted_key.split('.') {
        cur = cur.get(part)?;
    }
    cur.as_f64()
}

fn parse_first_f64(s: &str) -> Option<f64> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_digit() || (b == b'-' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit())
        {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit()
                    || matches!(bytes[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            if let Ok(n) = s[start..i].parse::<f64>() {
                return Some(n);
            }
        } else {
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_interleaved_stats_lower_is_better() {
        let cmp = compute_perf_comparison(
            "duration_ms".to_string(),
            false,
            1,
            vec![100.0, 102.0, 98.0, 104.0, 100.0],
            vec![60.0, 62.0, 58.0, 61.0, 59.0],
        )
        .unwrap();
        assert_eq!(cmp.stats_a.median, 100.0);
        assert_eq!(cmp.stats_b.median, 60.0);
        assert!((cmp.delta_pct - (-40.0)).abs() < 1e-6);
        assert_eq!(cmp.paired_wins, 5);
        assert!(cmp.improved);
    }

    #[test]
    fn computes_interleaved_stats_higher_is_better() {
        let cmp = compute_perf_comparison(
            "ops_per_sec".to_string(),
            true,
            1,
            vec![1000.0, 1050.0, 980.0],
            vec![1500.0, 1520.0, 1490.0],
        )
        .unwrap();
        assert!(cmp.delta_pct > 45.0);
        assert_eq!(cmp.paired_wins, 3);
        assert!(cmp.improved);
    }

    #[test]
    fn extracts_metrics_from_json_and_regex_like_prefix() {
        let json_out = "warmup done\n{\"metrics\": {\"p95_ms\": 12.75}}\n";
        let v1 = extract_metric_value(json_out, 99, None, Some("metrics.p95_ms")).unwrap();
        assert!((v1 - 12.75).abs() < 1e-6);

        let text_out = "benchmark finished\nthroughput ops/s:   4250.5\n";
        let v2 = extract_metric_value(text_out, 99, Some("ops/s:\\s*([0-9.]+)"), None).unwrap();
        assert!((v2 - 4250.5).abs() < 1e-6);

        let v3 = extract_metric_value("plain output", 123, None, None).unwrap();
        assert_eq!(v3, 123.0);
    }

    #[test]
    fn computes_p99_max_and_ci95_half_width() {
        // n = 5 samples: [10, 12, 14, 16, 18]
        // mean = 14.0, sum_sq_diff = 40.0, sample_stddev = sqrt(40 / 4) = sqrt(10)
        // t_{0.975, 4} = 2.776 => ci95 = 2.776 * sqrt(10) / sqrt(5) = 2.776 * sqrt(2)
        let samples = vec![18.0, 10.0, 14.0, 12.0, 16.0];
        let stats = compute_stats(&samples).unwrap();
        assert_eq!(stats.n, 5);
        assert_eq!(stats.min, 10.0);
        assert_eq!(stats.max, 18.0);
        assert_eq!(stats.p99, 18.0);
        let expected_ci95 = 2.776 * (10.0_f64).sqrt() / (5.0_f64).sqrt();
        assert!(
            (stats.ci95_half_width - expected_ci95).abs() < 1e-9,
            "expected ci95 {expected_ci95}, got {}",
            stats.ci95_half_width
        );

        // n = 1 => ci95_half_width == 0.0
        let single = compute_stats(&[42.0]).unwrap();
        assert_eq!(single.max, 42.0);
        assert_eq!(single.p99, 42.0);
        assert_eq!(single.ci95_half_width, 0.0);

        // n = 100 => p99 is 99th value, max is 100th value, t = 1.96
        let hundred: Vec<f64> = (1..=100).map(|x| x as f64).collect();
        let stats100 = compute_stats(&hundred).unwrap();
        assert_eq!(stats100.p99, 99.0);
        assert_eq!(stats100.max, 100.0);
        assert!(stats100.ci95_half_width > 5.0 && stats100.ci95_half_width < 6.0);
    }

    #[test]
    fn rsi_p0_06_significance_filters_rss_jitter_but_catches_real_regression() {
        // High-variance RSS jitter (+5% to +53% noise swings): NOT statistically significant
        let jitter = compute_perf_comparison(
            "peak_memory_kib".to_string(),
            false,
            0,
            vec![40000.0, 42000.0, 39000.0, 45000.0, 41000.0],
            vec![41500.0, 38500.0, 59000.0, 43000.0, 41200.0],
        )
        .unwrap();
        assert!(
            !is_statistically_significant_regression(&jitter, DEFAULT_GUARD_NOISE_FLOOR_PCT),
            "RSS jitter must not trigger a statistically significant regression veto"
        );

        // Genuine +15% peak memory regression with low variance: MUST be caught!
        let real_reg = compute_perf_comparison(
            "peak_memory_kib".to_string(),
            false,
            0,
            vec![40000.0, 40100.0, 39900.0, 40050.0, 39950.0],
            vec![46000.0, 46200.0, 45800.0, 46100.0, 45900.0],
        )
        .unwrap();
        assert!(
            is_statistically_significant_regression(&real_reg, DEFAULT_GUARD_NOISE_FLOOR_PCT),
            "consistent +15% peak memory regression must be caught"
        );

        // Genuine latency improvement: statistically significant
        let real_imp = compute_perf_comparison(
            "latency_ms".to_string(),
            false,
            0,
            vec![100.0, 101.0, 99.5, 100.5, 100.0],
            vec![75.0, 76.0, 74.5, 75.5, 75.0],
        )
        .unwrap();
        assert!(is_statistically_significant_improvement(&real_imp));
        assert!(!is_statistically_significant_regression(
            &real_imp,
            DEFAULT_GUARD_NOISE_FLOOR_PCT
        ));
    }

    #[test]
    fn q02_student_t_p_value_and_ci95_are_numerically_valid() {
        // Exact critical values for two-sided alpha = 0.05:
        // df = 1, t = 12.706204736 => p = 0.05
        let p_df1 = student_t_two_sided_p_value(12.706_204_736, 1.0);
        assert!((p_df1 - 0.05).abs() < 1e-4, "expected ~0.05, got {p_df1}");

        // df = 4, t = 2.776445105 => p = 0.05
        let p_df4 = student_t_two_sided_p_value(2.776_445_105, 4.0);
        assert!((p_df4 - 0.05).abs() < 1e-5, "expected ~0.05, got {p_df4}");

        // t = 0 => p = 1.0
        assert!((student_t_two_sided_p_value(0.0, 4.0) - 1.0).abs() < 1e-12);

        // Paired CI95 & p_value on strong latency improvement (-25%)
        let cmp = compute_perf_comparison(
            "latency_ms".to_string(),
            false,
            0,
            vec![100.0, 101.0, 99.5, 100.5, 100.0],
            vec![75.0, 76.0, 74.5, 75.5, 75.0],
        )
        .unwrap();
        assert!(cmp.ci95_low.is_finite() && cmp.ci95_high.is_finite());
        assert!(cmp.ci95_low <= cmp.ci95_high);
        assert!(cmp.ci95_high < 0.0);
        assert!((0.0..0.001).contains(&cmp.p_value));
        assert_eq!(
            cmp.classification,
            EffectClassification::ActionableImprovement
        );

        // Sub-threshold jitter (< 2% delta) even with tight variance => SUB_THRESHOLD_JITTER
        let jitter = compute_perf_comparison(
            "latency_ms".to_string(),
            false,
            0,
            vec![100.0, 100.1, 99.9, 100.0, 100.0],
            vec![99.0, 99.1, 98.9, 99.0, 99.0],
        )
        .unwrap();
        assert!(jitter.delta_pct.abs() < 2.0);
        assert_eq!(
            jitter.classification,
            EffectClassification::SubThresholdJitter
        );

        // Welch's two-sample t-test with unequal sample lengths
        let (w_lo, w_hi, w_p) = welch_diff_ci95_and_p_value(
            &[100.0, 101.0, 99.0, 100.5, 99.5],
            &[80.0, 81.0, 79.0, 80.5, 79.5, 80.2, 79.8],
        )
        .unwrap();
        assert!(w_lo < w_hi && w_hi < 0.0);
        assert!((0.0..0.001).contains(&w_p));
    }
}
