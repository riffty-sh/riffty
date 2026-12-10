use crate::model::{
    CostAttribution, CostKind, EfficiencyComparison, EfficiencyDeltas, EfficiencyReport,
    FinOpsAggregateReport, FinOpsCell, FinOpsCellOutcome, ObservedMetrics, PodResourceSpec,
    PricingModel,
};

const HOURS_PER_MONTH: f64 = 730.0;
const HOURS_PER_YEAR: f64 = 8760.0;

/// Minimum relative savings/delta percentage (`2.0%`) required before a FinOps cell without
/// an explicit verified verdict is treated as above sub-threshold jitter.
pub const FINOPS_SUB_THRESHOLD_PCT: f64 = 2.0;

pub const CORE_ONLY_CAPACITY_LIMITATION: &str = "Core-only capacity equivalence: saved vCPUs only reduce cloud bills when HPA or right-sizing reduces provisioned pods/nodes.";

/// Returns `true` when a FinOps cell's verdict and classification represent a statistically
/// verified outcome rather than `INCONCLUSIVE`, `SUB_THRESHOLD_JITTER`, or `INCONCLUSIVE_NOISE`.
pub fn is_verdict_verified(
    verdict: &str,
    classification: Option<&str>,
    delta_pct: Option<f64>,
) -> bool {
    if let Some(cls) = classification {
        let cls_norm = cls.trim().to_ascii_uppercase();
        if matches!(
            cls_norm.as_str(),
            "SUB_THRESHOLD_JITTER" | "INCONCLUSIVE_NOISE"
        ) {
            return false;
        }
    }

    let v_norm = verdict.trim().to_ascii_uppercase();
    if matches!(
        v_norm.as_str(),
        "" | "INCONCLUSIVE"
            | "INCONCLUSIVE_NOISE"
            | "SUB_THRESHOLD_JITTER"
            | "NO_OP"
            | "REJECTED_TAMPERED"
    ) {
        return false;
    }

    if let Some(d) = delta_pct
        && d.abs() < FINOPS_SUB_THRESHOLD_PCT
    {
        return false;
    }

    matches!(
        v_norm.as_str(),
        "VERIFIED_IMPROVED"
            | "VERIFIED_FINOPS_OR_CLEANUP"
            | "VERIFIED_BUG_FIX"
            | "VERIFIED_PROBE"
            | "PASS"
            | "IMPROVED"
            | "PARTIALLY_IMPROVEMENT"
            | "PARTIALLY_IMPROVED"
            | "ACTIONABLE_IMPROVEMENT"
            | "REGRESSED"
            | "FAIL"
            | "ACTIONABLE_REGRESSION"
            | "MIXED"
    )
}

/// Pure domain analyzer comparing baseline vs. optimized workload efficiency and estimating cost impact.
pub struct EfficiencyAnalyzer;

impl EfficiencyAnalyzer {
    pub fn compare(input: &EfficiencyComparison) -> EfficiencyReport {
        let baseline = &input.baseline_metrics;
        let optimized = &input.optimized_metrics;

        let deltas = EfficiencyDeltas {
            rps_pct: pct_delta(baseline.rps, optimized.rps),
            p99_pct: pct_delta(baseline.p99_ms, optimized.p99_ms),
            cpu_per_req_pct: pct_delta(
                baseline.effective_cpu_us_per_req(),
                optimized.effective_cpu_us_per_req(),
            ),
            pod_minutes_pct: pct_delta(baseline.pod_minutes, optimized.pod_minutes),
            memory_pct: pct_delta(baseline.memory_mib_avg, optimized.memory_mib_avg),
        };

        let baseline_slo = input.slo_policy.evaluate(baseline);
        let optimized_slo = input.slo_policy.evaluate(optimized);

        let mut assumptions = Vec::new();
        let mut limitations = Vec::new();

        let pricing_source = format!(
            "{} ({}, {})",
            input.pricing.provider, input.pricing.region, input.pricing.billing_model
        );

        let has_hpa_data = baseline.avg_replicas.is_some() && optimized.avg_replicas.is_some();

        let (baseline_cost, optimized_cost) = if has_hpa_data {
            let pod_spec = input.pod_spec.unwrap_or_else(|| {
                assumptions.push(
                    "No pod resource spec provided; defaulted to 1.0 vCPU and 1.0 GiB per replica."
                        .to_string(),
                );
                PodResourceSpec {
                    vcpu_request: 1.0,
                    mem_gib_request: 1.0,
                }
            });
            assumptions.push(format!(
                "Observed K8s HPA replica mode: {:.3} vCPU + {:.3} GiB per pod at ${:.4}/vCPU-hr and ${:.4}/GiB-hr.",
                pod_spec.vcpu_request,
                pod_spec.mem_gib_request,
                input.pricing.vcpu_per_hour,
                input.pricing.memory_gib_per_hour
            ));
            assumptions.push(
                "Monthly = hourly × 730 hrs; annual = hourly × 8760 hrs (steady-state extrapolation)."
                    .to_string(),
            );
            limitations.push(
                "Estimated cost based on normalized reference pricing and observed replica counts, not actual cloud billing invoices."
                    .to_string(),
            );

            let base_replicas = baseline.avg_replicas.unwrap_or(0.0);
            let opt_replicas = optimized.avg_replicas.unwrap_or(0.0);

            (
                hpa_cost_attribution(base_replicas, pod_spec, &input.pricing, &pricing_source),
                hpa_cost_attribution(opt_replicas, pod_spec, &input.pricing, &pricing_source),
            )
        } else {
            let target_rps = input
                .target_rps
                .or(baseline.rps)
                .or(optimized.rps)
                .unwrap_or(1000.0);
            let target_util = if input.pricing.target_utilization > 0.0 {
                input.pricing.target_utilization
            } else {
                0.70
            };

            assumptions.push(format!(
                "CPU capacity-equivalence mode at target throughput {:.2} RPS and {:.0}% target CPU utilization.",
                target_rps,
                target_util * 100.0
            ));
            assumptions.push(format!(
                "Compute priced at ${:.4}/vCPU-hr ({}); monthly = hourly × 730 hrs, annual = hourly × 8760 hrs.",
                input.pricing.vcpu_per_hour, pricing_source
            ));
            limitations.push(CORE_ONLY_CAPACITY_LIMITATION.to_string());

            let base_cost = capacity_equivalence_cost(
                baseline,
                target_rps,
                target_util,
                &input.pricing,
                &pricing_source,
                &mut limitations,
                "baseline",
            );
            let opt_cost = capacity_equivalence_cost(
                optimized,
                target_rps,
                target_util,
                &input.pricing,
                &pricing_source,
                &mut limitations,
                "optimized",
            );
            (base_cost, opt_cost)
        };

        let estimated_monthly_savings = baseline_cost.monthly_cost - optimized_cost.monthly_cost;
        let estimated_annual_savings = baseline_cost.annual_cost - optimized_cost.annual_cost;
        let savings_pct = if baseline_cost.monthly_cost > 0.0 {
            Some((estimated_monthly_savings / baseline_cost.monthly_cost) * 100.0)
        } else {
            None
        };

        let verified_by_delta = savings_pct
            .map(|d| d.abs() >= FINOPS_SUB_THRESHOLD_PCT)
            .unwrap_or(false);

        EfficiencyReport {
            modality: input.modality,
            active_providers: input.active_providers.clone(),
            baseline_metrics: baseline.clone(),
            optimized_metrics: optimized.clone(),
            deltas,
            baseline_slo,
            optimized_slo,
            baseline_cost,
            optimized_cost,
            estimated_monthly_savings,
            estimated_annual_savings,
            verified_only: false,
            statistical_verdict: None,
            raw_monthly_savings: estimated_monthly_savings,
            raw_annual_savings: estimated_annual_savings,
            verified_monthly_savings: if verified_by_delta {
                estimated_monthly_savings
            } else {
                0.0
            },
            verified_annual_savings: if verified_by_delta {
                estimated_annual_savings
            } else {
                0.0
            },
            savings_pct,
            idle_hourly_cost: None,
            shared_hourly_cost: None,
            assumptions,
            limitations,
        }
    }

    /// Applies `--verified-only` policy to a single-workload `EfficiencyReport`, recording both
    /// raw and verified-only totals and zeroing out `estimated_*_savings` to `$0.00` when
    /// `verified_only` is enabled and the verdict/classification is `INCONCLUSIVE` or sub-threshold jitter.
    pub fn apply_verified_only_policy(
        report: &mut EfficiencyReport,
        verified_only: bool,
        verdict: Option<&str>,
        classification: Option<&str>,
    ) {
        let raw_monthly = report.estimated_monthly_savings;
        let raw_annual = report.estimated_annual_savings;
        report.raw_monthly_savings = raw_monthly;
        report.raw_annual_savings = raw_annual;
        report.verified_only = verified_only;
        report.statistical_verdict = verdict.map(str::to_string);

        let is_verified = if let Some(v) = verdict {
            is_verdict_verified(v, classification, report.savings_pct)
        } else if let Some(cls) = classification {
            let norm = cls.trim().to_ascii_uppercase();
            !matches!(norm.as_str(), "SUB_THRESHOLD_JITTER" | "INCONCLUSIVE_NOISE")
        } else {
            report
                .savings_pct
                .map(|d| d.abs() >= FINOPS_SUB_THRESHOLD_PCT)
                .unwrap_or(false)
        };

        report.verified_monthly_savings = if is_verified { raw_monthly } else { 0.0 };
        report.verified_annual_savings = if is_verified { raw_annual } else { 0.0 };

        if verified_only {
            report.estimated_monthly_savings = report.verified_monthly_savings;
            report.estimated_annual_savings = report.verified_annual_savings;
            if !is_verified {
                report.savings_pct = Some(0.0);
                report.assumptions.push(format!(
                    "--verified-only active: non-verified/inconclusive cell (verdict={}) zeroed to $0.00 (raw=${:.2}/mo, ${:.2}/yr).",
                    verdict.unwrap_or("UNVERIFIED_SUB_THRESHOLD"),
                    raw_monthly,
                    raw_annual
                ));
            }
        }
    }

    /// Aggregates multiple FinOps cells, zeroing out `INCONCLUSIVE` or sub-threshold jitter cells
    /// to `$0.00` in verified-only totals (and in effective totals when `verified_only` is true).
    pub fn aggregate_cells(cells: &[FinOpsCell], verified_only: bool) -> FinOpsAggregateReport {
        let mut outcomes = Vec::with_capacity(cells.len());
        let mut verified_cells = 0usize;
        let mut zeroed_inconclusive_cells = 0usize;
        let mut raw_monthly_total = 0.0;
        let mut raw_annual_total = 0.0;
        let mut verified_monthly_total = 0.0;
        let mut verified_annual_total = 0.0;

        for cell in cells {
            let raw_monthly = cell.monthly_savings;
            let raw_annual = cell.annual_savings.unwrap_or(raw_monthly * 12.0);
            let verified = is_verdict_verified(
                &cell.verdict,
                cell.classification.as_deref(),
                cell.delta_pct,
            );

            let (ver_monthly, ver_annual) = if verified {
                verified_cells += 1;
                (raw_monthly, raw_annual)
            } else {
                zeroed_inconclusive_cells += 1;
                (0.0, 0.0)
            };

            let (eff_monthly, eff_annual) = if verified_only {
                (ver_monthly, ver_annual)
            } else {
                (raw_monthly, raw_annual)
            };

            raw_monthly_total += raw_monthly;
            raw_annual_total += raw_annual;
            verified_monthly_total += ver_monthly;
            verified_annual_total += ver_annual;

            outcomes.push(FinOpsCellOutcome {
                cell_id: cell.cell_id.clone(),
                verdict: cell.verdict.clone(),
                classification: cell.classification.clone(),
                verified,
                raw_monthly_savings: raw_monthly,
                raw_annual_savings: raw_annual,
                verified_monthly_savings: ver_monthly,
                verified_annual_savings: ver_annual,
                effective_monthly_savings: eff_monthly,
                effective_annual_savings: eff_annual,
            });
        }

        let (eff_monthly_total, eff_annual_total) = if verified_only {
            (verified_monthly_total, verified_annual_total)
        } else {
            (raw_monthly_total, raw_annual_total)
        };

        FinOpsAggregateReport {
            verified_only,
            total_cells: cells.len(),
            verified_cells,
            zeroed_inconclusive_cells,
            raw_monthly_savings_total: raw_monthly_total,
            raw_annual_savings_total: raw_annual_total,
            verified_monthly_savings_total: verified_monthly_total,
            verified_annual_savings_total: verified_annual_total,
            effective_monthly_savings_total: eff_monthly_total,
            effective_annual_savings_total: eff_annual_total,
            cells: outcomes,
        }
    }
}

fn hpa_cost_attribution(
    avg_replicas: f64,
    pod_spec: PodResourceSpec,
    pricing: &PricingModel,
    pricing_source: &str,
) -> CostAttribution {
    let per_pod_hourly = pod_spec.vcpu_request * pricing.vcpu_per_hour
        + pod_spec.mem_gib_request * pricing.memory_gib_per_hour;
    let hourly = (avg_replicas.max(0.0)) * per_pod_hourly;
    CostAttribution {
        kind: CostKind::Estimated,
        currency: pricing.currency.clone(),
        hourly_cost: hourly,
        monthly_cost: hourly * HOURS_PER_MONTH,
        annual_cost: hourly * HOURS_PER_YEAR,
        basis: format!(
            "Observed HPA replicas ({avg_replicas:.2} avg pods × ({:.2} vCPU + {:.2} GiB))",
            pod_spec.vcpu_request, pod_spec.mem_gib_request
        ),
        pricing_source: pricing_source.to_string(),
    }
}

fn capacity_equivalence_cost(
    metrics: &ObservedMetrics,
    target_rps: f64,
    target_utilization: f64,
    pricing: &PricingModel,
    pricing_source: &str,
    limitations: &mut Vec<String>,
    label: &str,
) -> CostAttribution {
    let cpu_us = match metrics.effective_cpu_us_per_req() {
        Some(v) if v >= 0.0 => v,
        _ => {
            limitations.push(format!(
                "Missing cpu_us_per_req and cpu_millicores_avg on {label} metrics; modeled vCPU cost set to 0.0."
            ));
            0.0
        }
    };

    let vcpus = ((target_rps * cpu_us) / 1_000_000.0) / target_utilization;
    let hourly = vcpus * pricing.vcpu_per_hour;

    CostAttribution {
        kind: CostKind::Estimated,
        currency: pricing.currency.clone(),
        hourly_cost: hourly,
        monthly_cost: hourly * HOURS_PER_MONTH,
        annual_cost: hourly * HOURS_PER_YEAR,
        basis: format!(
            "CPU capacity equivalence ({vcpus:.3} vCPUs = ({target_rps:.1} RPS × {cpu_us:.2} µs/req / 1e6) / {target_utilization:.2})"
        ),
        pricing_source: pricing_source.to_string(),
    }
}

fn pct_delta(baseline: Option<f64>, optimized: Option<f64>) -> Option<f64> {
    match (baseline, optimized) {
        (Some(b), Some(o)) if b.abs() > f64::EPSILON => Some(((o - b) / b) * 100.0),
        _ => None,
    }
}
