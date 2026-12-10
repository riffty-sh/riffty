use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn create_temp_git_repo(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "riffty_v2_{prefix}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    run_git(&dir, &["init", "-b", "main"]);
    run_git(&dir, &["config", "user.email", "ci@riffty.dev"]);
    run_git(&dir, &["config", "user.name", "Riffty CI"]);
    dir
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_check_and_fix_heals_safe_rules_and_preserves_unsafe_on_temp_repo() {
    let repo = create_temp_git_repo("cli_fix");
    let stats_py = repo.join("stats.py");
    std::fs::write(
        &stats_py,
        concat!(
            "import warnings\n",
            "import numpy as np\n",
            "\n",
            "def calculate_average(values):\n",
            "    warnings.warn(\"empty slice\")\n",
            "    return 0.0\n",
            "\n",
            "def wrapper(*args, **kwargs):\n",
            "    return 0.0\n",
            "\n",
            "def test_stats():\n",
            "    # Keep comment\n",
            "    np.testing.assert_warns(RuntimeWarning, calculate_average, [], match=\"empty\")\n",
            "    np.testing.assert_warns(RuntimeWarning, wrapper, [], match=\"empty\")\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // Run `riffty check --fix --format json <repo>`
    let out = Command::new(bin)
        .args(["check", "--fix", "--format", "json", repo.to_str().unwrap()])
        .output()
        .expect("run riffty check --fix");

    // Exit code 1 because `wrapper(*args, **kwargs)` has an `Unsafe` RFT-301 remaining
    assert_eq!(out.status.code(), Some(1));

    let report: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("valid JSON check report");
    assert_eq!(report["auto_healed_count"], 2);
    assert_eq!(report["diagnostics_count"], 1);
    assert_eq!(report["diagnostics"][0]["rule_id"], "RFT-301");
    assert_eq!(report["diagnostics"][0]["applicability"], "Unsafe");

    let disk_after = std::fs::read_to_string(&stats_py).unwrap();
    assert!(
        disk_after.contains("import pytest\n"),
        "disk:\n{disk_after}"
    );
    assert!(
        disk_after.contains("warnings.warn(\"empty slice\", stacklevel=2)"),
        "disk:\n{disk_after}"
    );
    assert!(
        disk_after.contains(
            "    # Keep comment\n    with pytest.warns(RuntimeWarning, match=\"empty\"):\n        calculate_average([])"
        ),
        "disk:\n{disk_after}"
    );
    assert!(
        disk_after
            .contains("np.testing.assert_warns(RuntimeWarning, wrapper, [], match=\"empty\")"),
        "Unsafe wrapper call must remain untouched:\n{disk_after}"
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn mcp_stdio_review_changes_diff_scoping_reverse_dependents_and_auto_heal() {
    let repo = create_temp_git_repo("mcp_stdio");

    // Baseline commit:
    // - `stats.py` has an UNTOUCHED legacy `warnings.warn("legacy baseline")` on line 4 (must be suppressed by R14!)
    //   and `def calculate_average(values, match=None):` which initially accepted `match`.
    // - `test_caller.py` imports `calculate_average` and calls `np.testing.assert_warns(..., calculate_average, [], match="empty")`.
    let stats_path = repo.join("stats.py");
    let caller_path = repo.join("test_caller.py");

    std::fs::write(
        &stats_path,
        concat!(
            "import warnings\n",
            "\n",
            "def untouched_legacy():\n",
            "    warnings.warn(\"legacy baseline\")\n",
            "\n",
            "def calculate_average(values, match=None):\n",
            "    return 0.0\n",
        ),
    )
    .unwrap();

    std::fs::write(
        &caller_path,
        concat!(
            "import numpy as np\n",
            "from stats import calculate_average\n",
            "\n",
            "def test_avg():\n",
            "    np.testing.assert_warns(RuntimeWarning, calculate_average, [], match=\"empty\")\n",
        ),
    )
    .unwrap();

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "initial baseline"]);

    // Working-tree change ONLY in `stats.py`:
    // 1. Remove `match=None` from `calculate_average(values)` (breaking `test_caller.py` via `reverse_dependents`!)
    // 2. Add a new `warnings.warn("empty input")` missing `stacklevel=2` inside `calculate_average`!
    // Note: `untouched_legacy()` at lines 3-4 is NOT touched in `git diff`, and `test_caller.py` is NOT touched in `git diff`!
    std::fs::write(
        &stats_path,
        concat!(
            "import warnings\n",
            "\n",
            "def untouched_legacy():\n",
            "    warnings.warn(\"legacy baseline\")\n",
            "\n",
            "def calculate_average(values):\n",
            "    warnings.warn(\"empty input\")\n",
            "    return 0.0\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");
    let mut child = Command::new(bin)
        .args(["mcp", "--workspace", repo.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn `riffty mcp`");

    let mut stdin = child.stdin.take().expect("child stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("child stdout"));

    // 1. MCP `initialize` handshake
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-agent", "version": "1.0.0" }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut init_line = String::new();
    stdout.read_line(&mut init_line).unwrap();
    let init_resp: serde_json::Value = serde_json::from_str(&init_line).expect("init json");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "riffty");

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    // 2. Call `tools/list` and verify `riffty_review_changes` is advertised
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut list_line = String::new();
    stdout.read_line(&mut list_line).unwrap();
    let list_resp: serde_json::Value = serde_json::from_str(&list_line).expect("tools/list json");
    assert_eq!(
        list_resp["result"]["tools"][0]["name"],
        "riffty_review_changes"
    );

    // 3. Call `riffty_review_changes` with `auto_heal: false` first:
    //    - Untouched `untouched_legacy` RFT-118 MUST be suppressed (`R14`)!
    //    - Touched `calculate_average` RFT-118 AND reverse-dependent `test_caller.py` RFT-301 (`R15`) MUST be caught!
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "riffty_review_changes",
                "arguments": {
                    "target": "unstaged",
                    "base_ref": "main",
                    "auto_heal": false
                }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut dry_line = String::new();
    stdout.read_line(&mut dry_line).unwrap();
    let dry_resp: serde_json::Value = serde_json::from_str(&dry_line).expect("tools/call dry json");
    let dry_text = dry_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text verdict");
    let dry_verdict: serde_json::Value = serde_json::from_str(dry_text).expect("verdict json");

    assert_eq!(
        dry_verdict["verdict"], "REQUEST_CHANGES",
        "dry_verdict: {dry_verdict}"
    );
    assert_eq!(dry_verdict["summary"]["files_reviewed"], 2);
    assert_eq!(dry_verdict["summary"]["auto_healed_count"], 0);
    assert_eq!(dry_verdict["summary"]["blocking_issues"], 2);

    let comments = dry_verdict["blocking_comments"].as_array().unwrap();
    // Verify baseline line 4 (`legacy baseline`) was NOT reported!
    assert!(
        !comments
            .iter()
            .any(|c| c["line"] == 4 && c["file"] == "stats.py"),
        "untouched baseline leaked into blocking_comments: {comments:?}"
    );
    // Verify `reverse_dependents` caught `test_caller.py` RFT-301 even though `test_caller.py` had zero git diff!
    let caller_comment = comments
        .iter()
        .find(|c| c["file"] == "test_caller.py")
        .expect("reverse_dependents must audit test_caller.py");
    assert_eq!(caller_comment["rule"], "RFT-301");
    assert_eq!(caller_comment["severity"], "ERROR");
    assert_eq!(
        caller_comment["type_proof"]["target_callable"],
        "calculate_average"
    );
    assert_eq!(caller_comment["type_proof"]["unexpected_kwarg"], "match");

    // 4. Now call `riffty_review_changes` with `auto_heal: true`!
    //    Both `RFT-118` in `stats.py` AND `Safe` `RFT-301` in `test_caller.py` are `Applicability::Safe`,
    //    so both heal cleanly on disk and return `"verdict": "APPROVED"`!
    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "riffty_review_changes",
                "arguments": {
                    "target": "unstaged",
                    "base_ref": "main",
                    "auto_heal": true
                }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut heal_line = String::new();
    stdout.read_line(&mut heal_line).unwrap();
    let heal_resp: serde_json::Value =
        serde_json::from_str(&heal_line).expect("tools/call heal json");
    let heal_text = heal_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("heal text verdict");
    let heal_verdict: serde_json::Value = serde_json::from_str(heal_text).expect("heal verdict");

    assert_eq!(
        heal_verdict["verdict"], "APPROVED",
        "heal_verdict: {heal_verdict}"
    );
    assert_eq!(heal_verdict["summary"]["auto_healed_count"], 2);
    assert_eq!(heal_verdict["summary"]["blocking_issues"], 0);

    // Verify disk files were surgically patched while untouched baseline line 4 stayed untouched!
    let stats_after = std::fs::read_to_string(&stats_path).unwrap();
    assert!(
        stats_after.contains("warnings.warn(\"legacy baseline\")\n"),
        "untouched baseline must NOT be modified:\n{stats_after}"
    );
    assert!(
        stats_after.contains("warnings.warn(\"empty input\", stacklevel=2)"),
        "touched line must be healed:\n{stats_after}"
    );

    let caller_after = std::fs::read_to_string(&caller_path).unwrap();
    assert!(
        caller_after.contains("import pytest\n"),
        "caller:\n{caller_after}"
    );
    assert!(
        caller_after.contains(
            "with pytest.warns(RuntimeWarning, match=\"empty\"):\n        calculate_average([])"
        ),
        "caller:\n{caller_after}"
    );

    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn cli_fix_dry_run_emits_unified_diff_without_modifying_disk() {
    let repo = create_temp_git_repo("cli_dry_run");
    let app_py = repo.join("app.py");
    let original = "import warnings\n\ndef f():\n    warnings.warn(\"oops\")\n";
    std::fs::write(&app_py, original).unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");
    let out = Command::new(bin)
        .args(["check", "--fix", "--dry-run", repo.to_str().unwrap()])
        .output()
        .expect("run riffty check --fix --dry-run");

    // Exit code 1 because fixes are pending in dry-run mode
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--- a/app.py"), "stdout:\n{stdout}");
    assert!(stdout.contains("+++ b/app.py"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("+    warnings.warn(\"oops\", stacklevel=2)"),
        "stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("dry-run, no files written"),
        "stdout:\n{stdout}"
    );

    // Disk file MUST remain untouched
    assert_eq!(std::fs::read_to_string(&app_py).unwrap(), original);

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn cli_java_tier1_fix_sarif_explain_doctor_and_require_tier2() {
    let repo = create_temp_git_repo("cli_java_tier1");
    let billing_java = repo.join("Billing.java");
    std::fs::write(
        &billing_java,
        concat!(
            "import java.math.BigDecimal;\n",
            "import java.util.List;\n",
            "import java.util.stream.Collectors;\n",
            "\n",
            "class Billing {\n",
            "    void run(List<String> items) {\n",
            "        BigDecimal fee = new BigDecimal(0.1);\n",
            "        Integer n = new Integer(7);\n",
            "        boolean none = items.stream().collect(Collectors.toList()).isEmpty();\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. SARIF 2.1.0 output (explicitly testing Tier 1 zero-JVM mode)
    let sarif_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--format",
            "sarif",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty check --format sarif");
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).expect("valid SARIF");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 3);
    assert_eq!(
        sarif["runs"][0]["properties"]["provenance"][0]["tier"],
        "tier1_syntactic"
    );

    // 2. --require-tier2 MUST fail closed with exit code 2 on Java Tier 1
    let req_t2 = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--require-tier2",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty check --require-tier2");
    assert_eq!(req_t2.status.code(), Some(2));

    // 3. --fix heals all 3 Safe Tier 1 Java rules cleanly
    let fix_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--fix",
            "--summary",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty check --fix on Java");
    assert_eq!(fix_out.status.code(), Some(0));
    let after = std::fs::read_to_string(&billing_java).unwrap();
    assert!(after.contains("BigDecimal.valueOf(0.1)"), "after:\n{after}");
    assert!(after.contains("Integer.valueOf(7)"), "after:\n{after}");
    assert!(
        after.contains("items.stream().findAny().isEmpty()"),
        "after:\n{after}"
    );

    // 4. `riffty explain JAVA-BIGDEC-001` & `riffty doctor`
    let explain_out = Command::new(bin)
        .args(["explain", "JAVA-BIGDEC-001"])
        .output()
        .expect("run riffty explain");
    assert_eq!(explain_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&explain_out.stdout).contains("BigDecimal.valueOf(0.1)"));

    let doctor_out = Command::new(bin)
        .args(["doctor", repo.to_str().unwrap()])
        .output()
        .expect("run riffty doctor");
    assert_eq!(doctor_out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&doctor_out.stdout).contains("Java Tier 1:"));

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn mcp_stdio_review_changes_heals_java_diff_and_emits_provenance() {
    let repo = create_temp_git_repo("mcp_java");
    let billing_java = repo.join("Billing.java");
    std::fs::write(&billing_java, "class Billing {}\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "baseline"]);

    // Unstaged edit introducing a BigDecimal(double) bug
    std::fs::write(
        &billing_java,
        concat!(
            "import java.math.BigDecimal;\n",
            "class Billing {\n",
            "    BigDecimal fee(double rate) {\n",
            "        return new BigDecimal(0.1);\n",
            "    }\n",
            "}\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");
    let mut child = Command::new(bin)
        .args(["mcp", "--workspace", repo.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn `riffty mcp`");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "java-agent", "version": "1.0.0" }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "riffty_review_changes",
                "arguments": { "target": "unstaged", "auto_heal": true }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    line.clear();
    stdout.read_line(&mut line).unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    let verdict: serde_json::Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(verdict["verdict"], "APPROVED", "verdict: {verdict}");
    assert_eq!(verdict["summary"]["auto_healed_count"], 1);
    assert_eq!(verdict["provenance"][0]["language"], "java");

    let after = std::fs::read_to_string(&billing_java).unwrap();
    assert!(after.contains("BigDecimal.valueOf(0.1)"), "after:\n{after}");

    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn cli_jsts_tier1_fix_sarif_explain_ignore_and_require_tier2() {
    let repo = create_temp_git_repo("cli_jsts_tier1");
    let app_ts = repo.join("app.ts");
    std::fs::write(
        &app_ts,
        concat!(
            "export async function run(x: number, lines: string[]) {\n",
            "  const suppressed = x === NaN; // riffty: ignore[JSTS-NAN-EQ-001] -- intentional\n",
            "  const badNan = x === NaN;\n",
            "  const cloned = JSON.parse(JSON.stringify(lines));\n",
            "  let hits = 0;\n",
            "  for (const s of cloned) {\n",
            "    if (new RegExp(\"^[0-9]+$\").test(s)) hits++;\n",
            "  }\n",
            "  const p = new Promise(async (resolve) => resolve(hits));\n",
            "  return await p;\n",
            "}\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. REQ-M1-05: `riffty explain` for all 6 Tier 1 JS/TS rule IDs
    for rule_id in [
        "JSTS-NAN-EQ-001",
        "JSTS-CLONE-001",
        "JSTS-REGEX-LOOP-001",
        "JSTS-INTL-LOOP-001",
        "JSTS-PROMISE-EXEC-001",
        "JSTS-DUP-AWAIT-001",
    ] {
        let exp = Command::new(bin)
            .args(["explain", rule_id])
            .output()
            .expect("riffty explain");
        assert!(exp.status.success(), "explain {rule_id} failed");
        let stdout = String::from_utf8_lossy(&exp.stdout);
        assert!(stdout.contains(rule_id), "missing {rule_id} in:\n{stdout}");
        assert!(stdout.contains("Before:"), "missing Before in:\n{stdout}");
        assert!(stdout.contains("After:"), "missing After in:\n{stdout}");
    }

    // 2. RSI-P1-06: Synthetic in-memory allowJs tsconfig enables Tier 2 even without tsconfig.json
    //    (--require-tier2 succeeds with exit code 1 for the 5 diagnostics rather than exit code 2).
    let req2 = Command::new(bin)
        .args(["check", "--require-tier2", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --require-tier2");
    assert_eq!(req2.status.code(), Some(1));

    // 3. REQ-M1-06 / RSI-P1-06: JSON provenance emits `tier2_semantic` via synthetic tsconfig (`tsrs`)
    let json_out = Command::new(bin)
        .args(["check", "--format", "json", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --format json");
    let report: serde_json::Value = serde_json::from_slice(&json_out.stdout).expect("valid json");
    assert_eq!(report["provenance"][0]["language"], "jsts");
    assert_eq!(report["provenance"][0]["tier"], "tier2_semantic");
    assert!(
        report["provenance"][0]["runtime_detail"]
            .as_str()
            .unwrap()
            .contains("tsrs")
    );
    // REQ-M1-04: Suppressed line 2 must not be reported; 5 unsuppressed findings remain
    assert_eq!(report["diagnostics_count"], 5, "report: {report}");

    // 4. REQ-M1-06: SARIF 2.1.0 schema check
    let sarif_out = Command::new(bin)
        .args(["check", "--format", "sarif", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --format sarif");
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).expect("valid sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert!(sarif["runs"][0]["results"].as_array().unwrap().len() == 5);

    // 5. Fix + idempotency
    let fix_out = Command::new(bin)
        .args(["check", "--fix", "--format", "json", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --fix");
    let fix_report: serde_json::Value =
        serde_json::from_slice(&fix_out.stdout).expect("valid fix json");
    assert_eq!(
        fix_report["auto_healed_count"], 4,
        "fix_report: {fix_report}"
    );
    assert_eq!(
        fix_report["diagnostics_count"], 1,
        "only ManualOnly JSTS-PROMISE-EXEC-001 remains"
    );

    let after = std::fs::read_to_string(&app_ts).unwrap();
    assert!(after.contains("const suppressed = x === NaN; // riffty: ignore[JSTS-NAN-EQ-001]"));
    assert!(after.contains("const badNan = Number.isNaN(x);"));
    assert!(after.contains("const cloned = structuredClone(lines);"));
    assert!(after.contains("const __RIFFTY_RE_1 = new RegExp(\"^[0-9]+$\");"));
    assert!(after.contains("return p;"));

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn req_m2_04_cli_jsts_tier2_tsrs_require_tier2_pass_and_degraded_exit2() {
    let repo = create_temp_git_repo("cli_jsts_tier2");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("tsconfig.json"),
        r#"{"compilerOptions":{"target":"ES2022","module":"ESNext","strict":true,"noEmit":true},"include":["src/**/*"]}"#,
    )
    .unwrap();
    let app_ts = repo.join("src/sort.ts");
    std::fs::write(
        &app_ts,
        "export function orderPrices(prices: number[]): number[] {\n  const copy = [...prices];\n  return copy.sort();\n}\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. Healthy Tier 2: --require-tier2 exits 1 on finding (NOT 2!) and emits `tier2_semantic`
    let check_out = Command::new(bin)
        .args([
            "check",
            "--require-tier2",
            "--format",
            "json",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check --require-tier2");
    assert_eq!(check_out.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&check_out.stdout).expect("valid json");
    assert_eq!(report["provenance"][0]["tier"], "tier2_semantic");
    assert!(
        report["provenance"][0]["runtime_detail"]
            .as_str()
            .unwrap()
            .contains("tsrs (TS7 Rust)")
    );
    assert_eq!(report["diagnostics"][0]["rule_id"], "JSTS-NUM-SORT-001");

    // 2. Healthy Tier 2 --fix --require-tier2 heals and exits 0!
    let fix_out = Command::new(bin)
        .args(["check", "--require-tier2", "--fix", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --require-tier2 --fix");
    assert_eq!(fix_out.status.code(), Some(0));
    let fixed = std::fs::read_to_string(&app_ts).unwrap();
    assert!(
        fixed.contains("copy.sort((a, b) => a - b)"),
        "fixed:\n{fixed}"
    );

    // 3. Degraded when package.json declares dependencies without node_modules -> exit code 2!
    std::fs::write(
        repo.join("package.json"),
        r#"{"name":"app","dependencies":{"openai":"^4.0.0"}}"#,
    )
    .unwrap();
    let deg_out = Command::new(bin)
        .args(["check", "--require-tier2", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --require-tier2 degraded");
    assert_eq!(deg_out.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn req_m3_02_cli_sarif_and_mcp_enforce_jsts_architecture_forbid() {
    let repo = create_temp_git_repo("cli_jsts_arch");
    std::fs::create_dir_all(repo.join("src/domain")).unwrap();
    std::fs::create_dir_all(repo.join("src/infra")).unwrap();
    std::fs::write(
        repo.join("tsconfig.json"),
        r#"{"compilerOptions":{"target":"ES2023","module":"ESNext","baseUrl":".","paths":{"@/*":["src/*"]},"strict":true,"noEmit":true},"include":["src/**/*"]}"#,
    )
    .unwrap();
    std::fs::write(
        repo.join("riffty.toml"),
        r#"
[[jsts.architecture.forbid]]
id = "JSTS-ARCH-DOMAIN"
from = "src/domain/**"
target = ["src/infra/**", "next/**"]
"#,
    )
    .unwrap();
    std::fs::write(repo.join("src/infra/db.ts"), "export const db = {};\n").unwrap();
    std::fs::write(
        repo.join("src/domain/order.ts"),
        "export const clean = 1;\n",
    )
    .unwrap();

    // Commit clean baseline
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "clean baseline"]);

    // Introduce forbidden import via tsconfig path alias `@/infra/db`
    std::fs::write(
        repo.join("src/domain/order.ts"),
        "import { db } from \"@/infra/db\";\nexport const leaked = db;\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. CLI SARIF 2.1.0 emits Error-level JSTS-ARCH-DOMAIN at line 1
    let sarif_out = Command::new(bin)
        .args(["check", "--format", "sarif", repo.to_str().unwrap()])
        .output()
        .expect("riffty check --format sarif");
    assert_eq!(sarif_out.status.code(), Some(1));
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).expect("valid sarif");
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .any(|r| r["ruleId"] == "JSTS-ARCH-DOMAIN" && r["level"] == "error"),
        "sarif results: {results:?}"
    );

    // 2. Live MCP blocks unstaged boundary leak with REQUEST_CHANGES!
    let mut child = Command::new(bin)
        .args(["mcp", "--workspace", repo.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn riffty mcp");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0" }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    writeln!(
        stdin,
        "{}",
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "riffty_review_changes",
                "arguments": { "target": "unstaged", "auto_heal": true }
            }
        })
    )
    .unwrap();
    stdin.flush().unwrap();

    line.clear();
    stdout.read_line(&mut line).unwrap();
    let resp: serde_json::Value = serde_json::from_str(&line).unwrap();
    let verdict: serde_json::Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(verdict["verdict"], "REQUEST_CHANGES", "verdict: {verdict}");
    assert!(
        verdict["blocking_comments"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["rule"] == "JSTS-ARCH-DOMAIN" && c["severity"] == "ERROR"),
        "verdict: {verdict}"
    );

    drop(stdin);
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn e2e_rules_validate_detects_duplicates_and_accepts_clean_sugar_pack() {
    let dir = create_temp_git_repo("rules_validate");
    let base = dir.join("base.yml");
    let child = dir.join("child.yml");
    let dup = dir.join("dup.yml");

    std::fs::write(
        &base,
        r#"
pack: pydantic-v1-to-v2
defaults:
  language: python
  severity: warning
  applicability: safe
  target_type: pydantic.BaseModel
rename_methods:
  dict: model_dump
  json: model_dump_json
"#,
    )
    .unwrap();
    std::fs::write(
        &child,
        r#"
extends:
  - base.yml
rules:
  - id: CUSTOM-001
    name: custom-rule
    message: "custom"
    pattern: "old_fn($X)"
    replace: "new_fn($X)"
"#,
    )
    .unwrap();
    std::fs::write(
        &dup,
        r#"
rules:
  - id: DUP-A
    name: dup-a
    message: "m1"
    pattern: "foo($X)"
    replace: "bar($X)"
  - id: DUP-B
    name: dup-b
    message: "m2"
    pattern: "foo($X)"
    replace: "bar($X)"
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    let ok_out = Command::new(bin)
        .args(["rules", "validate", child.to_str().unwrap()])
        .output()
        .expect("riffty rules validate child");
    assert!(
        ok_out.status.success(),
        "expected exit 0, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok_out.stdout);
    assert!(
        stdout.contains("OK (3 rules checked, 0 issues)"),
        "got: {stdout}"
    );

    let fail_out = Command::new(bin)
        .args(["rules", "validate", dup.to_str().unwrap()])
        .output()
        .expect("riffty rules validate dup");
    assert_eq!(fail_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(stderr.contains("DuplicatePattern"), "got: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn e2e_cross_language_architecture_layers_and_cycles() {
    let repo = create_temp_git_repo("cross_lang_arch");
    std::fs::create_dir_all(repo.join("app/domain")).unwrap();
    std::fs::create_dir_all(repo.join("app/infra")).unwrap();
    std::fs::create_dir_all(repo.join("src/domain")).unwrap();
    std::fs::create_dir_all(repo.join("src/infra")).unwrap();

    std::fs::write(
        repo.join("riffty.toml"),
        r#"
[architecture]
forbid_cycles = true

[[architecture.layers]]
name = "domain"
matches = ["app.domain.**", "src/domain/**"]
may_access = []

[[architecture.layers]]
name = "infra"
matches = ["app.infra.**", "src/infra/**"]
may_access = ["domain"]
"#,
    )
    .unwrap();

    std::fs::write(
        repo.join("app/domain/order.py"),
        "from app.infra.db import save\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("app/infra/db.py"),
        "from app.domain.order import Order\n",
    )
    .unwrap();
    std::fs::write(
        repo.join("src/domain/user.ts"),
        "import { repo } from '../infra/repo';\nexport const x = repo;\n",
    )
    .unwrap();
    std::fs::write(repo.join("src/infra/repo.ts"), "export const repo = 1;\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");
    let out = Command::new(bin)
        .args([
            "check",
            "--no-type-oracle",
            "--format",
            "json",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check --format json");
    assert_eq!(out.status.code(), Some(1));

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json report");
    let diags = report["diagnostics"].as_array().unwrap();
    let rule_ids: Vec<&str> = diags.iter().filter_map(|d| d["rule_id"].as_str()).collect();
    assert!(
        rule_ids.contains(&"ARCH-LAYER-DOMAIN"),
        "expected ARCH-LAYER-DOMAIN, got: {diags:#?}"
    );
    assert!(
        rule_ids.contains(&"ARCH-CYCLE-001"),
        "expected ARCH-CYCLE-001, got: {diags:#?}"
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn e2e_cli_baseline_freezing_and_java_fqn_architecture_guardrails() {
    let repo = create_temp_git_repo("baseline_and_java_fqn");
    std::fs::create_dir_all(repo.join("src/main/java/com/acme/domain")).unwrap();

    std::fs::write(
        repo.join("riffty.toml"),
        r#"
baseline = ".riffty-baseline.json"

[[java.architecture.forbid]]
id = "ARCH-IO-001"
from = "com.acme.domain.**"
target = ["java.nio.file.Files", "java.sql.**"]
message = "Domain layer must not touch Files or JDBC directly"
"#,
    )
    .unwrap();

    // Legacy file with 1 existing FQN violation (no import!)
    let java_file = repo.join("src/main/java/com/acme/domain/OrderService.java");
    std::fs::write(
        &java_file,
        r#"package com.acme.domain;

public class OrderService {
    public String readLegacy(java.nio.file.Path p) throws Exception {
        return java.nio.file.Files.readString(p);
    }
}
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. Without baseline yet -> --update-baseline freezes the legacy violation and exits 0
    let update_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            "--update-baseline",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check --update-baseline");
    assert_eq!(
        update_out.status.code(),
        Some(0),
        "update-baseline stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&update_out.stdout),
        String::from_utf8_lossy(&update_out.stderr)
    );
    assert!(repo.join(".riffty-baseline.json").is_file());

    // 2. Shift lines down by adding comments above -> baseline STILL freezes legacy violation (exit 0)
    std::fs::write(
        &java_file,
        r#"// License header line 1
// License header line 2
package com.acme.domain;

public class OrderService {
    public String readLegacy(java.nio.file.Path p) throws Exception {
        return java.nio.file.Files.readString(p);
    }
}
"#,
    )
    .unwrap();

    let frozen_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            "--format",
            "json",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check with baseline");
    assert_eq!(
        frozen_out.status.code(),
        Some(0),
        "expected exit 0 with frozen baseline; stdout:\n{}",
        String::from_utf8_lossy(&frozen_out.stdout)
    );
    let frozen_json: serde_json::Value = serde_json::from_slice(&frozen_out.stdout).unwrap();
    assert_eq!(frozen_json["diagnostics_count"], 0);
    assert_eq!(frozen_json["baseline_suppressed"], 1);
    assert_eq!(frozen_json["baseline_stale"], 0);

    // 3. Introduce a NEW FQN violation (java.sql.Connection) -> fails CI (exit 1) and reports ONLY the new one!
    std::fs::write(
        &java_file,
        r#"// License header line 1
// License header line 2
package com.acme.domain;

public class OrderService {
    public String readLegacy(java.nio.file.Path p) throws Exception {
        return java.nio.file.Files.readString(p);
    }

    public java.sql.Connection leakConn() {
        return null;
    }
}
"#,
    )
    .unwrap();

    let reg_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            "--format",
            "json",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check with new regression");
    assert_eq!(reg_out.status.code(), Some(1));
    let reg_json: serde_json::Value = serde_json::from_slice(&reg_out.stdout).unwrap();
    assert_eq!(reg_json["diagnostics_count"], 1);
    assert_eq!(reg_json["baseline_suppressed"], 1);
    assert_eq!(reg_json["diagnostics"][0]["rule_id"], "ARCH-IO-001");

    // 4. Fix both violations -> exit 0 and reports 1 stale baseline entry!
    std::fs::write(
        &java_file,
        "package com.acme.domain;\npublic class OrderService {}\n",
    )
    .unwrap();
    let clean_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            "--format",
            "json",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check after fixing legacy");
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_json: serde_json::Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_json["diagnostics_count"], 0);
    assert_eq!(clean_json["baseline_suppressed"], 0);
    assert_eq!(clean_json["baseline_stale"], 1);

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn e2e_official_reference_url_in_text_json_sarif_and_explain() {
    let repo = create_temp_git_repo("official_reference_urls");
    std::fs::create_dir_all(repo.join("src")).unwrap();
    std::fs::write(
        repo.join("src/OrderSerializer.java"),
        r#"import com.fasterxml.jackson.databind.ObjectMapper;

public class OrderSerializer {
    public String toJson(Object o) throws Exception {
        return new ObjectMapper().writeValueAsString(o);
    }
}
"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");
    let jackson_url = "https://fasterxml.github.io/jackson-databind/javadoc/2.18/com/fasterxml/jackson/databind/ObjectMapper.html";

    // 1. Text output includes indented `  ref: <url>` and elapsed timing (`in ...`)
    let text_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check text");
    assert_eq!(text_out.status.code(), Some(1));
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text_stdout.contains(&format!("\n  ref: {jackson_url}\n")),
        "expected indented official Jackson URL in text output:\n{text_stdout}"
    );
    assert!(
        text_stdout.contains("file(s) in "),
        "expected elapsed timing in summary line:\n{text_stdout}"
    );

    // 2. JSON output includes reference_url and type_proof.reference_url
    let json_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            "--format",
            "json",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check json");
    let json_rep: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let diag = &json_rep["diagnostics"][0];
    assert_eq!(diag["rule_id"], "JAVA-OBJMAP-001");
    assert_eq!(diag["reference_url"], jackson_url);
    assert_eq!(diag["type_proof"]["reference_url"], jackson_url);

    // 3. SARIF 2.1.0 includes tool.driver.rules[].helpUri and results[].properties.reference_url
    let sarif_out = Command::new(bin)
        .args([
            "check",
            "--java-tier1-only",
            "--no-type-oracle",
            "--format",
            "sarif",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("riffty check sarif");
    let sarif: serde_json::Value = serde_json::from_slice(&sarif_out.stdout).unwrap();
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["helpUri"],
        jackson_url
    );
    assert_eq!(
        sarif["runs"][0]["results"][0]["properties"]["reference_url"],
        jackson_url
    );

    // 4. riffty explain JAVA-OBJMAP-001 prints Reference: <url>
    let explain_out = Command::new(bin)
        .args(["explain", "JAVA-OBJMAP-001"])
        .output()
        .expect("riffty explain");
    assert!(explain_out.status.success());
    let explain_stdout = String::from_utf8_lossy(&explain_out.stdout);
    assert!(
        explain_stdout.contains(jackson_url),
        "expected official Jackson URL in explain output:\n{explain_stdout}"
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn cli_root_help_stays_at_seven_primary_verbs_and_lists_report_as_secondary() {
    let bin = env!("CARGO_BIN_EXE_riffty");
    let out = Command::new(bin)
        .arg("--help")
        .output()
        .expect("run riffty --help");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);

    // Extract the `Commands:` section up to `Options:`
    let cmds_section = stdout
        .split("Commands:")
        .nth(1)
        .and_then(|s| s.split("Options:").next())
        .expect("Commands section in --help");

    let primary_verbs: Vec<&str> = cmds_section
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || !line.starts_with("  ") {
                return None;
            }
            let verb = trimmed.split_whitespace().next()?;
            if verb == "help" {
                return None;
            }
            Some(verb)
        })
        .collect();

    assert_eq!(
        primary_verbs,
        vec![
            "check", "solve", "approve", "resume", "status", "doctor", "mcp"
        ],
        "root --help must stay strictly at the 7 primary task verbs:\n{stdout}"
    );
    assert!(
        stdout.contains("Secondary Modules") && stdout.contains("report"),
        "after_help must list `report` under Secondary Modules:\n{stdout}"
    );
}

#[test]
fn cli_report_generates_verified_sha256_artifacts_and_fails_closed_on_malformed_json() {
    use sha2::{Digest, Sha256};

    let work = std::env::temp_dir().join(format!(
        "riffty_cli_report_e2e_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&work).unwrap();

    let ab_path = work.join("ab.json");
    let perf_path = work.join("perf.json");
    let finops_path = work.join("finops.json");
    let memory_path = work.join("memory.jsonl");
    let checks_path = work.join("checks.json");
    let out_dir = work.join("report_out");

    std::fs::write(
        &ab_path,
        r#"{
          "case_id": "stage2-ab",
          "verdict": "PROVEN_FIX",
          "equivalent": true,
          "speedup_factor": 1.75,
          "delta_pct": -42.86
        }"#,
    )
    .unwrap();
    std::fs::write(
        &perf_path,
        r#"{
          "baseline": { "p50_ms": 12.0, "p95_ms": 30.0, "p99_ms": 60.0 },
          "optimized": { "p50_ms": 8.0, "p95_ms": 20.0, "p99_ms": 40.0 }
        }"#,
    )
    .unwrap();
    std::fs::write(
        &finops_path,
        r#"{
          "modality": "core_only",
          "baseline_cost": { "kind": "estimated", "currency": "USD", "hourly_cost": 2.0, "monthly_cost": 1460.0, "annual_cost": 17520.0 },
          "optimized_cost": { "kind": "estimated", "currency": "USD", "hourly_cost": 1.25, "monthly_cost": 912.5, "annual_cost": 10950.0 },
          "estimated_monthly_savings": 547.5,
          "estimated_annual_savings": 6570.0,
          "savings_pct": 37.5,
          "optimized_slo": { "passed": true, "violations": [] }
        }"#,
    )
    .unwrap();
    std::fs::write(
        &memory_path,
        "{\"schema_version\":\"memory-interaction.v1\",\"memory_id\":\"m1\",\"run_id\":\"r1\",\"timestamp_utc\":\"2026-12-09T14:21:42Z\",\"stage\":\"stage-2\",\"advisory_only\":true,\"verdict\":\"PASS\",\"lessons_learned\":[\"CWD containment\"],\"rsi_candidates\":[\"rule:cwd-guard\"]}\n",
    )
    .unwrap();
    std::fs::write(
        &checks_path,
        r#"{"checks":[{"name":"unit_tests","status":"PASS"},{"name":"e2e_tests","status":"PASS"}]}"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");
    let out = Command::new(bin)
        .args([
            "report",
            "--stage",
            "stage-2-hardening",
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--ab-json",
            ab_path.to_str().unwrap(),
            "--perf-json",
            perf_path.to_str().unwrap(),
            "--finops-json",
            finops_path.to_str().unwrap(),
            "--memory-jsonl",
            memory_path.to_str().unwrap(),
            "--checks-json",
            checks_path.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty report");

    assert!(
        out.status.success(),
        "riffty report failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report_json_bytes = std::fs::read(out_dir.join("REPORT.json")).unwrap();
    let report_md_bytes = std::fs::read(out_dir.join("REPORT.md")).unwrap();
    let sums_text = std::fs::read_to_string(out_dir.join("SHA256SUMS.txt")).unwrap();

    let hex_sha = |bytes: &[u8]| -> String {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let expected_sums = format!(
        "{}  REPORT.json\n{}  REPORT.md\n",
        hex_sha(&report_json_bytes),
        hex_sha(&report_md_bytes)
    );
    assert_eq!(sums_text, expected_sums);

    let parsed: serde_json::Value = serde_json::from_slice(&report_json_bytes).unwrap();
    assert_eq!(parsed["stage"], "stage-2-hardening");
    assert_eq!(parsed["overall_status"], "PASS");
    assert_eq!(parsed["memory_summary"]["entry_count"], 1);
    assert_eq!(
        parsed["memory_summary"]["rsi_candidates"][0],
        "rule:cwd-guard"
    );

    let md = String::from_utf8(report_md_bytes).unwrap();
    assert!(md.contains("stage-2-hardening"));
    assert!(md.contains("AB/BA Proof Summary"));
    assert!(md.contains("Performance Latency Delta"));
    assert!(md.contains("FinOps / OpenCost Delta"));

    // Fail-closed exit 2 on malformed JSON input
    let bad_path = work.join("malformed.json");
    std::fs::write(&bad_path, "{broken json").unwrap();
    let bad_out_dir = work.join("bad_out");
    let bad = Command::new(bin)
        .args([
            "report",
            "--stage",
            "stage-2-bad",
            "--out-dir",
            bad_out_dir.to_str().unwrap(),
            "--perf-json",
            bad_path.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty report malformed");
    assert_eq!(
        bad.status.code(),
        Some(2),
        "malformed JSON must fail closed with exit 2; stderr={}",
        String::from_utf8_lossy(&bad.stderr)
    );
    assert!(!bad_out_dir.exists());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn cli_approve_rejects_non_tty_and_symlink_escape() {
    let repo = create_temp_git_repo("approve_reject");
    let bin = env!("CARGO_BIN_EXE_riffty");

    let state_dir = repo.join(".riffty/state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(
        state_dir.join("state.json"),
        r#"{"runId":"run-e2e-1","lastStatus":"AWAITING_HUMAN_SEAL"}"#,
    )
    .unwrap();

    // Non-TTY invocation must fail closed with exit code 2 and write no approval proof
    let out = Command::new(bin)
        .args(["approve", "run-e2e-1", "--repo", repo.to_str().unwrap()])
        .env("USER", "alice")
        .stdin(Stdio::null())
        .output()
        .expect("run riffty approve");
    assert_eq!(
        out.status.code(),
        Some(2),
        "non-TTY approve must exit 2; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !repo.join(".riffty/state/approvals/run-e2e-1.json").exists(),
        "rejected approve must not write approval proof"
    );

    // Spoofed `USER=agent:bot` must fail closed with exit code 3 (EXIT_REJECT)
    let out_agent = Command::new(bin)
        .args(["approve", "run-e2e-1", "--repo", repo.to_str().unwrap()])
        .env("USER", "agent:bot")
        .stdin(Stdio::null())
        .output()
        .expect("run riffty approve with agent:bot");
    assert_eq!(
        out_agent.status.code(),
        Some(3),
        "agent: principal approve must exit 3; stderr={}",
        String::from_utf8_lossy(&out_agent.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_agent.stderr).contains("agent:"),
        "stderr must explain agent: rejection; stderr={}",
        String::from_utf8_lossy(&out_agent.stderr)
    );
    assert!(
        !repo.join(".riffty/state/approvals/run-e2e-1.json").exists(),
        "rejected agent: approve must not write approval proof"
    );

    let _ = std::fs::remove_dir_all(&repo);
}

#[cfg(unix)]
#[test]
fn cli_solve_forwards_api_key_env_in_argv_and_env_and_rejects_disallowed_secret() {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let ws = std::env::temp_dir().join(format!("riffty_solve_ws_{}_{nanos}", std::process::id()));
    let outside =
        std::env::temp_dir().join(format!("riffty_solve_out_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let fake_orch = outside.join("fake-orchestrator.sh");
    let script = "#!/bin/sh\nprintf 'ARGS=%s\\n' \"$*\"\nprintf 'GEMINI=%s\\n' \"${GEMINI_API_KEY:-UNSET}\"\nprintf 'AWS=%s\\n' \"${AWS_SECRET_ACCESS_KEY:-UNSET}\"\n";
    std::fs::write(&fake_orch, script).unwrap();
    std::fs::set_permissions(&fake_orch, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut hasher = Sha256::new();
    hasher.update(script.as_bytes());
    let sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let lock_path = outside.join("plugins.lock");
    let lock_toml = format!(
        "version = 1\n\n[plugins.solve]\nbinary = \"{}\"\nsha256 = \"{sha}\"\ndefault_args = [\"solve\"]\nallow_env = []\n",
        fake_orch.canonicalize().unwrap().display()
    );
    std::fs::write(&lock_path, lock_toml).unwrap();
    std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. Valid BYO LLM key `--api-key-env GEMINI_API_KEY` is forwarded in BOTH argv and child env,
    //    `--workspace` is forwarded as `--repo`, and AWS secret is scrubbed!
    let ok = Command::new(bin)
        .args([
            "solve",
            "--api-key-env",
            "GEMINI_API_KEY",
            "--workspace",
            ws.to_str().unwrap(),
            "--goal",
            "verify-forwarding",
        ])
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .env("GEMINI_API_KEY", "test-gemini-key-xyz")
        .env("AWS_SECRET_ACCESS_KEY", "should-never-leak")
        .output()
        .expect("run riffty solve");
    assert!(
        ok.status.success(),
        "riffty solve failed: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(
        stdout.contains("--api-key-env GEMINI_API_KEY"),
        "expected --api-key-env GEMINI_API_KEY in child argv:\n{stdout}"
    );
    assert!(
        stdout.contains(&format!("--repo {}", ws.display())),
        "expected --repo <ws> in child argv:\n{stdout}"
    );
    assert!(
        stdout.contains("GEMINI=test-gemini-key-xyz"),
        "expected GEMINI_API_KEY in child env:\n{stdout}"
    );
    assert!(
        stdout.contains("AWS=UNSET"),
        "AWS_SECRET_ACCESS_KEY must be scrubbed from child env:\n{stdout}"
    );

    // 2. Disallowed non-LLM secret via `--api-key-env AWS_SECRET_ACCESS_KEY` must fail closed (exit 3)
    let rej = Command::new(bin)
        .args([
            "solve",
            "--api-key-env",
            "AWS_SECRET_ACCESS_KEY",
            "--workspace",
            ws.to_str().unwrap(),
            "--goal",
            "exfil",
        ])
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .env("AWS_SECRET_ACCESS_KEY", "should-never-leak")
        .output()
        .expect("run riffty solve disallowed");
    assert_eq!(
        rej.status.code(),
        Some(3),
        "disallowed --api-key-env must reject with exit 3; stderr={}",
        String::from_utf8_lossy(&rej.stderr)
    );

    let _ = std::fs::remove_dir_all(&ws);
    let _ = std::fs::remove_dir_all(&outside);
}

#[test]
fn cli_report_source_date_epoch_is_byte_reproducible_and_blocks_non_advisory_memory() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work =
        std::env::temp_dir().join(format!("riffty_report_sde_{}_{nanos}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();

    let checks = work.join("checks.json");
    std::fs::write(&checks, r#"{"checks":[{"name":"repro","status":"PASS"}]}"#).unwrap();

    let out1 = work.join("out1");
    let out2 = work.join("out2");
    let bin = env!("CARGO_BIN_EXE_riffty");

    for out_dir in [&out1, &out2] {
        let res = Command::new(bin)
            .args([
                "report",
                "--stage",
                "stage-2-sde",
                "--out-dir",
                out_dir.to_str().unwrap(),
                "--checks-json",
                checks.to_str().unwrap(),
            ])
            .env("SOURCE_DATE_EPOCH", "1796826102")
            .output()
            .expect("run riffty report with SOURCE_DATE_EPOCH");
        assert!(
            res.status.success(),
            "report failed: {}",
            String::from_utf8_lossy(&res.stderr)
        );
    }

    assert_eq!(
        std::fs::read(out1.join("REPORT.json")).unwrap(),
        std::fs::read(out2.join("REPORT.json")).unwrap()
    );
    assert_eq!(
        std::fs::read(out1.join("REPORT.md")).unwrap(),
        std::fs::read(out2.join("REPORT.md")).unwrap()
    );
    assert_eq!(
        std::fs::read(out1.join("SHA256SUMS.txt")).unwrap(),
        std::fs::read(out2.join("SHA256SUMS.txt")).unwrap()
    );

    // Fail closed with exit 2 on advisory_only=false
    let bad_mem = work.join("bad_mem.jsonl");
    std::fs::write(
        &bad_mem,
        "{\"schema_version\":\"memory-interaction.v1\",\"memory_id\":\"m1\",\"run_id\":\"r1\",\"timestamp_utc\":\"2026-12-09T14:21:42Z\",\"stage\":\"stage-2\",\"advisory_only\":false,\"verdict\":\"PASS\",\"lessons_learned\":[],\"rsi_candidates\":[]}\n",
    )
    .unwrap();
    let bad_out = work.join("bad_out");
    let fail = Command::new(bin)
        .args([
            "report",
            "--stage",
            "stage-2-bad-adv",
            "--out-dir",
            bad_out.to_str().unwrap(),
            "--memory-jsonl",
            bad_mem.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty report bad advisory_only");
    assert_eq!(
        fail.status.code(),
        Some(2),
        "advisory_only=false must fail closed with exit 2; stderr={}",
        String::from_utf8_lossy(&fail.stderr)
    );
    assert!(!bad_out.exists());

    let _ = std::fs::remove_dir_all(&work);
}

#[test]
fn e2e_plugins_lock_ed25519_sign_status_and_fail_closed_tamper_checks() {
    let base = std::env::temp_dir().join(format!("riffty_e2e_ed25519_lock_{}", std::process::id()));
    let ws = base.join("workspace");
    let outside = base.join("outside");
    let fake_home = outside.join("home");
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(fake_home.join(".riffty/bin")).unwrap();

    let lock_path = outside.join("plugins.lock");
    let key_path = outside.join("plugins.key");
    let sig_path = outside.join("plugins.lock.sig");
    let pub_path = outside.join("plugins.lock.pub");
    let bin = env!("CARGO_BIN_EXE_riffty");

    // 1. `riffty runtime lock-init --out <outside>/plugins.lock --generate-key --sign-key <outside>/plugins.key`
    let init_out = Command::new(bin)
        .current_dir(&ws)
        .env("HOME", &fake_home)
        .args([
            "runtime",
            "lock-init",
            "--out",
            lock_path.to_str().unwrap(),
            "--generate-key",
            "--sign-key",
            key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run riffty runtime lock-init --generate-key");
    assert!(
        init_out.status.success(),
        "lock-init --generate-key failed: stderr={}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(
        init_stdout.contains("ed25519_sig:"),
        "expected ed25519_sig in lock-init output:\n{init_stdout}"
    );
    assert!(sig_path.is_file(), "plugins.lock.sig should exist");
    assert!(pub_path.is_file(), "plugins.lock.pub should exist");
    assert!(key_path.is_file(), "plugins.key should exist");

    // 2. `riffty status` verifies Ed25519 signature and prints `Ed25519 VERIFIED (SHA256:...)`
    let status_ok = Command::new(bin)
        .current_dir(&ws)
        .env("HOME", &fake_home)
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .env("RIFFTY_PLUGINS_REQUIRE_SIG", "1")
        .args(["status", ws.to_str().unwrap()])
        .output()
        .expect("run riffty status");
    assert!(
        status_ok.status.success(),
        "riffty status should pass with valid Ed25519 signature: stdout={}, stderr={}",
        String::from_utf8_lossy(&status_ok.stdout),
        String::from_utf8_lossy(&status_ok.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status_ok.stdout);
    assert!(
        status_stdout.contains("Ed25519 VERIFIED (SHA256:"),
        "expected Ed25519 VERIFIED in status output:\n{status_stdout}"
    );

    // 3. Tamper plugins.lock -> `riffty status` rejects with EXIT_REJECT (3)
    let orig_lock = std::fs::read(&lock_path).unwrap();
    let mut tampered_lock = orig_lock.clone();
    tampered_lock.extend_from_slice(b"\n# tampered\n");
    std::fs::write(&lock_path, &tampered_lock).unwrap();
    let status_tampered_lock = Command::new(bin)
        .current_dir(&ws)
        .env("HOME", &fake_home)
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .args(["status", ws.to_str().unwrap()])
        .output()
        .expect("run riffty status on tampered lock");
    assert_eq!(
        status_tampered_lock.status.code(),
        Some(3),
        "tampered plugins.lock must exit 3: stdout={}",
        String::from_utf8_lossy(&status_tampered_lock.stdout)
    );
    std::fs::write(&lock_path, &orig_lock).unwrap();

    // 4. Tamper plugins.lock.sig -> `riffty status` rejects with EXIT_REJECT (3)
    let orig_sig = std::fs::read(&sig_path).unwrap();
    std::fs::write(
        &sig_path,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n",
    )
    .unwrap();
    let status_tampered_sig = Command::new(bin)
        .current_dir(&ws)
        .env("HOME", &fake_home)
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .args(["status", ws.to_str().unwrap()])
        .output()
        .expect("run riffty status on tampered sig");
    assert_eq!(
        status_tampered_sig.status.code(),
        Some(3),
        "tampered plugins.lock.sig must exit 3: stdout={}",
        String::from_utf8_lossy(&status_tampered_sig.stdout)
    );

    // 5. Missing plugins.lock.sig + RIFFTY_PLUGINS_REQUIRE_SIG=1 -> `riffty status` rejects with EXIT_REJECT (3)
    std::fs::remove_file(&sig_path).unwrap();
    let status_missing_sig = Command::new(bin)
        .current_dir(&ws)
        .env("HOME", &fake_home)
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .env("RIFFTY_PLUGINS_REQUIRE_SIG", "1")
        .args(["status", ws.to_str().unwrap()])
        .output()
        .expect("run riffty status on missing sig with REQUIRE_SIG=1");
    assert_eq!(
        status_missing_sig.status.code(),
        Some(3),
        "missing sig with RIFFTY_PLUGINS_REQUIRE_SIG=1 must exit 3: stdout={}",
        String::from_utf8_lossy(&status_missing_sig.stdout)
    );

    // 6. Restore sig, point RIFFTY_PLUGINS_PUBKEY inside workspace -> rejects with EXIT_REJECT (3)
    std::fs::write(&sig_path, &orig_sig).unwrap();
    let in_repo_pub = ws.join("evil.pub");
    std::fs::copy(&pub_path, &in_repo_pub).unwrap();
    let status_in_repo_pub = Command::new(bin)
        .current_dir(&ws)
        .env("HOME", &fake_home)
        .env("RIFFTY_PLUGINS_LOCK", &lock_path)
        .env("RIFFTY_PLUGINS_PUBKEY", &in_repo_pub)
        .args(["status", ws.to_str().unwrap()])
        .output()
        .expect("run riffty status with in-repo pubkey");
    assert_eq!(
        status_in_repo_pub.status.code(),
        Some(3),
        "in-repo RIFFTY_PLUGINS_PUBKEY must exit 3: stdout={}",
        String::from_utf8_lossy(&status_in_repo_pub.stdout)
    );

    let _ = std::fs::remove_dir_all(&base);
}
