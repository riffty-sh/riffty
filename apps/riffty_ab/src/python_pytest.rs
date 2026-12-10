use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use riffty_ab_core::{SampleStats, stats::compute_stats};
use serde::{Deserialize, Serialize};

const OUTPUT_SENTINEL: &str = "__RIFFTY_PYTEST_JSON__:";

#[derive(Debug, clap::Args)]
pub struct PythonPytestArgs {
    /// Python interpreter executable (default: `python3`)
    #[arg(long, default_value = "python3")]
    pub python: String,

    /// Optional working directory for running pytest
    #[arg(long)]
    pub cwd: Option<PathBuf>,

    /// Execute pytest in-process via `pytest_runtest_protocol` + `-p no:cacheprovider`,
    /// eliminating 600-900ms subprocess cold-start noise (fails closed if any test is skipped)
    #[arg(long)]
    pub in_process: bool,

    /// Number of warmup iterations before measured runs
    #[arg(long, default_value_t = 1)]
    pub warmup: usize,

    /// Number of measured iterations
    #[arg(long, default_value_t = 5)]
    pub iterations: usize,

    /// Optional output path for structured JSON report
    #[arg(long)]
    pub out_json: Option<PathBuf>,

    /// Pytest node IDs, test file paths, or extra pytest arguments
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub pytest_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawDriverPayload {
    pub collected_count: usize,
    pub skipped_items: Vec<String>,
    pub failed_items: Vec<String>,
    pub latency_ms: Vec<f64>,
    pub cpu_us: Vec<f64>,
    pub peak_memory_kib: Vec<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PythonPytestReport {
    pub mode: String,
    pub collected_count: usize,
    pub warmup_runs: usize,
    pub measured_iterations: usize,
    pub skipped_items: Vec<String>,
    pub failed_items: Vec<String>,
    pub latency_ms: Vec<f64>,
    pub cpu_us: Vec<f64>,
    pub peak_memory_kib: Vec<f64>,
    pub stats_latency_ms: SampleStats,
    pub stats_cpu_us: SampleStats,
    pub stats_peak_memory_kib: SampleStats,
}

/// Builds the self-contained Python in-process pytest driver that invokes
/// `pytest_runtest_protocol` with `-p no:cacheprovider` and fails closed on any skip or failure.
pub fn build_in_process_driver_script(
    warmup: usize,
    iterations: usize,
    pytest_args: &[String],
) -> String {
    let args_json = serde_json::to_string(pytest_args).unwrap_or_else(|_| "[]".to_string());
    format!(
        r#"import json, resource, sys, time, tracemalloc, pytest

WARMUP = {warmup}
ITERATIONS = {iterations}
EXTRA_ARGS = json.loads({args_json:?})

class _RifftyInProcessHarness:
    def __init__(self):
        self.collected_count = 0
        self.skipped_items = []
        self.failed_items = []
        self.latency_ms = []
        self.cpu_us = []
        self.peak_memory_kib = []

    def pytest_runtest_logreport(self, report):
        if getattr(report, "skipped", False):
            self.skipped_items.append(getattr(report, "nodeid", "<unknown>"))
        elif getattr(report, "failed", False):
            self.failed_items.append(getattr(report, "nodeid", "<unknown>"))

    def pytest_runtestloop(self, session):
        items = list(session.items)
        self.collected_count = len(items)
        if not items:
            return True
        ihook = session.ihook
        total = WARMUP + ITERATIONS
        for run_idx in range(total):
            tracemalloc.start()
            ru_before = resource.getrusage(resource.RUSAGE_SELF)
            t0 = time.perf_counter_ns()
            for i, item in enumerate(items):
                nextitem = items[i + 1] if i + 1 < len(items) else None
                ihook.pytest_runtest_protocol(item=item, nextitem=nextitem)
                if getattr(session, "shouldfail", False) or getattr(session, "shouldstop", False):
                    break
            t1 = time.perf_counter_ns()
            ru_after = resource.getrusage(resource.RUSAGE_SELF)
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            if self.skipped_items or self.failed_items:
                return True
            if run_idx >= WARMUP:
                self.latency_ms.append((t1 - t0) / 1_000_000.0)
                cpu_s = (ru_after.ru_utime - ru_before.ru_utime) + (ru_after.ru_stime - ru_before.ru_stime)
                self.cpu_us.append(max(0.0, cpu_s * 1_000_000.0))
                self.peak_memory_kib.append(peak_bytes / 1024.0)
        return True

harness = _RifftyInProcessHarness()
pytest_cmd = ["-p", "no:cacheprovider", "-q"] + EXTRA_ARGS
pytest.main(pytest_cmd, plugins=[harness])
payload = {{
    "collected_count": harness.collected_count,
    "skipped_items": harness.skipped_items,
    "failed_items": harness.failed_items,
    "latency_ms": harness.latency_ms,
    "cpu_us": harness.cpu_us,
    "peak_memory_kib": harness.peak_memory_kib,
}}
print("{OUTPUT_SENTINEL}" + json.dumps(payload))
if harness.skipped_items or harness.failed_items or harness.collected_count == 0:
    sys.exit(1)
"#
    )
}

pub fn parse_in_process_driver_output(
    stdout: &str,
    warmup_runs: usize,
    expected_iterations: usize,
) -> Result<PythonPytestReport, String> {
    let json_str = stdout
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix(OUTPUT_SENTINEL))
        .ok_or_else(|| {
            "in-process pytest driver did not emit structured JSON sentinel".to_string()
        })?;

    let payload: RawDriverPayload = serde_json::from_str(json_str)
        .map_err(|e| format!("invalid JSON from in-process pytest driver: {e}"))?;

    if !payload.skipped_items.is_empty() {
        return Err(format!(
            "FAIL-CLOSED: {} test(s) were skipped during python-pytest --in-process: {}",
            payload.skipped_items.len(),
            payload.skipped_items.join(", ")
        ));
    }
    if !payload.failed_items.is_empty() {
        return Err(format!(
            "FAIL-CLOSED: {} test(s) failed during python-pytest --in-process: {}",
            payload.failed_items.len(),
            payload.failed_items.join(", ")
        ));
    }
    if payload.collected_count == 0 {
        return Err("FAIL-CLOSED: 0 tests collected during python-pytest --in-process".to_string());
    }
    if payload.latency_ms.len() != expected_iterations {
        return Err(format!(
            "expected {} measured iterations, got {}",
            expected_iterations,
            payload.latency_ms.len()
        ));
    }

    let stats_latency_ms = compute_stats(&payload.latency_ms)?;
    let stats_cpu_us = compute_stats(&payload.cpu_us)?;
    let stats_peak_memory_kib = compute_stats(&payload.peak_memory_kib)?;

    Ok(PythonPytestReport {
        mode: "in_process".to_string(),
        collected_count: payload.collected_count,
        warmup_runs,
        measured_iterations: payload.latency_ms.len(),
        skipped_items: payload.skipped_items,
        failed_items: payload.failed_items,
        latency_ms: payload.latency_ms,
        cpu_us: payload.cpu_us,
        peak_memory_kib: payload.peak_memory_kib,
        stats_latency_ms,
        stats_cpu_us,
        stats_peak_memory_kib,
    })
}

pub fn run_python_pytest(args: PythonPytestArgs) -> Result<PythonPytestReport, String> {
    if args.iterations == 0 {
        return Err("--iterations must be >= 1".to_string());
    }

    let report = if args.in_process {
        let script =
            build_in_process_driver_script(args.warmup, args.iterations, &args.pytest_args);
        let mut cmd = Command::new(&args.python);
        cmd.arg("-c").arg(&script);
        if let Some(ref cwd) = args.cwd {
            cmd.current_dir(cwd);
        }
        let output = cmd
            .output()
            .map_err(|e| format!("failed to launch `{}`: {e}", args.python))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        match parse_in_process_driver_output(&stdout, args.warmup, args.iterations) {
            Ok(rep) => rep,
            Err(parse_err) => {
                if !stderr.trim().is_empty() {
                    return Err(format!("{parse_err}\nstderr: {}", stderr.trim()));
                }
                return Err(parse_err);
            }
        }
    } else {
        let mut latency_ms = Vec::with_capacity(args.iterations);
        let total = args.warmup + args.iterations;
        for idx in 0..total {
            let t0 = Instant::now();
            let mut cmd = Command::new(&args.python);
            cmd.arg("-m")
                .arg("pytest")
                .arg("-p")
                .arg("no:cacheprovider")
                .arg("-q")
                .args(&args.pytest_args);
            if let Some(ref cwd) = args.cwd {
                cmd.current_dir(cwd);
            }
            let output = cmd
                .output()
                .map_err(|e| format!("failed to launch `{}`: {e}", args.python))?;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !output.status.success() {
                return Err(format!(
                    "pytest subprocess failed (exit {:?}): {}{}",
                    output.status.code(),
                    stdout.trim(),
                    stderr.trim()
                ));
            }
            if stdout.contains(" skipped") {
                return Err(format!(
                    "FAIL-CLOSED: skipped test(s) detected in pytest output: {}",
                    stdout.trim()
                ));
            }
            if idx >= args.warmup {
                latency_ms.push(elapsed_ms);
            }
        }
        let zeros = vec![0.0; latency_ms.len()];
        let stats_latency_ms = compute_stats(&latency_ms)?;
        let stats_cpu_us = compute_stats(&zeros)?;
        let stats_peak_memory_kib = compute_stats(&zeros)?;
        PythonPytestReport {
            mode: "subprocess".to_string(),
            collected_count: 1,
            warmup_runs: args.warmup,
            measured_iterations: latency_ms.len(),
            skipped_items: Vec::new(),
            failed_items: Vec::new(),
            latency_ms,
            cpu_us: zeros.clone(),
            peak_memory_kib: zeros,
            stats_latency_ms,
            stats_cpu_us,
            stats_peak_memory_kib,
        }
    };

    let json_pretty = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("failed to serialize PythonPytestReport: {e}"))?;

    if let Some(ref out_json) = args.out_json {
        if let Some(parent) = out_json.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        std::fs::write(out_json, format!("{json_pretty}\n"))
            .map_err(|e| format!("failed to write {}: {e}", out_json.display()))?;
        println!(
            "PYTHON-PYTEST: mode={} | tests={} | median_ms={:.3} | iters={}",
            report.mode,
            report.collected_count,
            report.stats_latency_ms.median,
            report.measured_iterations
        );
    } else {
        println!("{json_pretty}");
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsi_p0_06_in_process_driver_uses_protocol_and_disables_cacheprovider() {
        let script =
            build_in_process_driver_script(1, 5, &["tests/test_fast.py::test_ok".to_string()]);
        assert!(script.contains("pytest_runtest_protocol"));
        assert!(script.contains("\"-p\", \"no:cacheprovider\""));
        assert!(script.contains("skipped_items"));
        assert!(script.contains("tracemalloc"));
    }

    #[test]
    fn rsi_p0_06_parse_driver_output_succeeds_and_fails_closed_on_skips() {
        let ok_stdout = format!(
            "some test print\n{OUTPUT_SENTINEL}{}",
            serde_json::json!({
                "collected_count": 2,
                "skipped_items": [],
                "failed_items": [],
                "latency_ms": [1.2, 1.1, 1.3],
                "cpu_us": [1000.0, 950.0, 1050.0],
                "peak_memory_kib": [128.0, 128.5, 127.5]
            })
        );
        let rep = parse_in_process_driver_output(&ok_stdout, 1, 3).unwrap();
        assert_eq!(rep.mode, "in_process");
        assert_eq!(rep.collected_count, 2);
        assert_eq!(rep.measured_iterations, 3);
        assert!((rep.stats_latency_ms.median - 1.2).abs() < 1e-9);

        // Fail-closed when ANY test is skipped
        let skip_stdout = format!(
            "{OUTPUT_SENTINEL}{}",
            serde_json::json!({
                "collected_count": 2,
                "skipped_items": ["tests/test_a.py::test_skipped"],
                "failed_items": [],
                "latency_ms": [],
                "cpu_us": [],
                "peak_memory_kib": []
            })
        );
        let err = parse_in_process_driver_output(&skip_stdout, 1, 3).unwrap_err();
        assert!(
            err.contains("FAIL-CLOSED") && err.contains("skipped"),
            "got: {err}"
        );

        // Fail-closed when 0 tests collected
        let empty_stdout = format!(
            "{OUTPUT_SENTINEL}{}",
            serde_json::json!({
                "collected_count": 0,
                "skipped_items": [],
                "failed_items": [],
                "latency_ms": [],
                "cpu_us": [],
                "peak_memory_kib": []
            })
        );
        let err_empty = parse_in_process_driver_output(&empty_stdout, 1, 3).unwrap_err();
        assert!(err_empty.contains("0 tests collected"), "got: {err_empty}");
    }

    #[test]
    fn rsi_p0_06_in_process_executes_hermetic_python_driver_and_catches_skips() {
        let tmp = std::env::temp_dir().join(format!(
            "riffty-ab-inproc-pytest-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        // Hermetic stub `pytest.py` in cwd so this test runs without requiring host pytest installed
        std::fs::write(
            tmp.join("pytest.py"),
            r#"
class _Report:
    def __init__(self, nodeid, skipped=False, failed=False):
        self.nodeid = nodeid
        self.skipped = skipped
        self.failed = failed

class _IHook:
    def __init__(self, plugins, skip_mode):
        self._plugins = plugins
        self._skip_mode = skip_mode
    def pytest_runtest_protocol(self, item, nextitem):
        _ = sum(range(200))
        for p in self._plugins:
            p.pytest_runtest_logreport(_Report(item, skipped=self._skip_mode))

class _Session:
    def __init__(self, items, plugins, skip_mode):
        self.items = items
        self.ihook = _IHook(plugins, skip_mode)
        self.shouldfail = False
        self.shouldstop = False

def main(args, plugins=None):
    assert "-p" in args and "no:cacheprovider" in args
    skip_mode = "--simulate-skip" in args
    sess = _Session(["test_mod.py::test_one"], plugins or [], skip_mode)
    for p in (plugins or []):
        p.pytest_runtestloop(sess)
    return 0
"#,
        )
        .unwrap();

        let out_json = tmp.join("pytest_out.json");
        let rep = run_python_pytest(PythonPytestArgs {
            python: "python3".to_string(),
            cwd: Some(tmp.clone()),
            in_process: true,
            warmup: 1,
            iterations: 3,
            out_json: Some(out_json.clone()),
            pytest_args: vec!["test_mod.py::test_one".to_string()],
        })
        .unwrap();
        assert_eq!(rep.mode, "in_process");
        assert_eq!(rep.collected_count, 1);
        assert_eq!(rep.measured_iterations, 3);
        assert!(out_json.is_file());

        // Simulated skip MUST fail closed
        let skip_err = run_python_pytest(PythonPytestArgs {
            python: "python3".to_string(),
            cwd: Some(tmp.clone()),
            in_process: true,
            warmup: 1,
            iterations: 3,
            out_json: None,
            pytest_args: vec!["--simulate-skip".to_string()],
        })
        .unwrap_err();
        assert!(
            skip_err.contains("FAIL-CLOSED") && skip_err.contains("skipped"),
            "got: {skip_err}"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
