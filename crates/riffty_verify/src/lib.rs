//! Deterministic 5-gate issue verification module (`riffty_verify`).
//!
//! Proves whether a candidate issue (e.g., from an LLM audit or static rule scan)
//! is a real, production-relevant bug using five deterministic gates:
//! 1. **Reachability**: Static caller scan across production vs test/benchmark trees.
//! 2. **Target Runtime & Real Domain**: Manifest runtime check (`pom.xml`, `pyproject.toml`,
//!    `package.json`) + finite-domain enum/switch hazard check.
//! 3. **Pre-Fix Reproduction (FAIL)**: Executes `--repro-cmd` on untouched baseline.
//! 4. **Deterministic Fix (PASS)**: Runs `riffty check --fix`, verifies non-empty mutation,
//!    and asserts `--repro-cmd` flips from FAIL to PASS.
//! 5. **Upstream Regression Gate**: Runs `--upstream-test-cmd` to verify zero regressions.

pub mod domain;
pub mod model;
pub mod reachability;
pub mod runner;
pub mod runtime;

pub use model::{
    CommandOutcome, DomainHazardStatus, FixGateReport, GateStatus, PriorityTier, ReachabilityClass,
    ReachabilityReport, RealDomainReport, RegressionReport, ReproGateReport, RuntimeApplicability,
    RuntimeReport, Verdict, VerifyReport, VerifyRequest,
};
pub use runner::run_verification;

/// Render a compact, deterministic human-readable text report.
pub fn format_text_report(report: &VerifyReport) -> String {
    let mut out = String::new();
    out.push_str("=== riffty verify — Deterministic 5-Gate Issue Verification ===\n");
    out.push_str(&format!("Repo:     {}\n", report.repo_root));
    out.push_str(&format!("Targets:  {}\n", report.targets.join(", ")));
    if let Some(rule) = &report.rule_id {
        out.push_str(&format!("Rule:     {rule}\n"));
    }
    out.push_str(&format!(
        "Gate 1 [Reachability]:   {:?} ({:?}) — {}\n",
        report.gate1_reachability.status,
        report.gate1_reachability.classification,
        report.gate1_reachability.detail
    ));
    out.push_str(&format!(
        "Gate 2 [Target Runtime]: {:?} ({:?}) — {}\n",
        report.gate2_runtime.status,
        report.gate2_runtime.applicability,
        report.gate2_runtime.detail
    ));
    out.push_str(&format!(
        "Gate 2b [Real Domain]:   {:?} ({:?}) — {}\n",
        report.gate2b_real_domain.status,
        report.gate2b_real_domain.hazard,
        report.gate2b_real_domain.detail
    ));
    out.push_str(&format!(
        "Gate 3 [Pre-Fix Repro]:  {:?} — {}\n",
        report.gate3_pre_fix_repro.status, report.gate3_pre_fix_repro.detail
    ));
    out.push_str(&format!(
        "Gate 4 [riffty --fix]:   {:?} — {}\n",
        report.gate4_deterministic_fix.status, report.gate4_deterministic_fix.detail
    ));
    out.push_str(&format!(
        "Gate 5 [Regression]:     {:?} — {}\n",
        report.gate5_upstream_regression.status, report.gate5_upstream_regression.detail
    ));
    out.push_str(&format!(
        "Verdict:  [{:?}] {:?} — {}\n",
        report.priority, report.verdict, report.summary
    ));
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("riffty_verify_{label}_{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn gate1_distinguishes_prod_reachable_vs_public_api_only_vs_test_only() {
        let root = make_temp_dir("reach");
        let main_dir = root.join("src/main/java/demo");
        let test_dir = root.join("src/test/java/demo");
        fs::create_dir_all(&main_dir).unwrap();
        fs::create_dir_all(&test_dir).unwrap();

        let target = main_dir.join("Decimal64.java");
        fs::write(
            &target,
            "public class Decimal64 {\n  public static Decimal64 fromDouble(double v, int s) { return null; }\n  static void helperOnlyInTests() {}\n}\n",
        )
        .unwrap();
        fs::write(
            main_dir.join("ServerMain.java"),
            "public class ServerMain {\n  public static void main(String[] a) { LogFactory.configure(); }\n}\n",
        )
        .unwrap();
        let log_factory = main_dir.join("LogFactory.java");
        fs::write(
            &log_factory,
            "public class LogFactory {\n  public static void configure() {}\n}\n",
        )
        .unwrap();
        fs::write(
            test_dir.join("Decimal64Test.java"),
            "class Decimal64Test { void t() { Decimal64.fromDouble(1.0, 2); Decimal64.helperOnlyInTests(); } }\n",
        )
        .unwrap();

        let r_prod = reachability::check_reachability(&root, &[log_factory], Some("configure"));
        assert_eq!(r_prod.classification, ReachabilityClass::ProdReachable);
        assert_eq!(r_prod.production_caller_files.len(), 1);

        let r_pub = reachability::check_reachability(
            &root,
            std::slice::from_ref(&target),
            Some("fromDouble"),
        );
        assert_eq!(r_pub.classification, ReachabilityClass::PublicApiOnly);
        assert_eq!(r_pub.test_caller_files.len(), 1);

        let r_test = reachability::check_reachability(&root, &[target], Some("helperOnlyInTests"));
        assert_eq!(r_test.classification, ReachabilityClass::TestOrDeadOnly);
        assert_eq!(r_test.status, GateStatus::Fail);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gate2_detects_jep400_defensive_charset_on_jdk21_vs_active_on_jdk17() {
        let root17 = make_temp_dir("jdk17");
        fs::write(
            root17.join("pom.xml"),
            "<project><properties><maven.compiler.release>17</maven.compiler.release></properties></project>",
        )
        .unwrap();
        let rep17 = runtime::check_target_runtime(&root17, Some("JAVA-YAML-CHARSET-ISR-001"));
        assert_eq!(
            rep17.applicability,
            RuntimeApplicability::ActiveOnTargetRuntime
        );

        let root21 = make_temp_dir("jdk21");
        fs::write(
            root21.join("pom.xml"),
            "<project><properties><maven.compiler.release>21</maven.compiler.release></properties></project>",
        )
        .unwrap();
        let rep21 = runtime::check_target_runtime(&root21, Some("JAVA-YAML-CHARSET-ISR-001"));
        assert_eq!(rep21.applicability, RuntimeApplicability::DefensiveOnly);

        let _ = fs::remove_dir_all(&root17);
        let _ = fs::remove_dir_all(&root21);
    }

    #[test]
    fn gate2b_catches_latent_enum_vs_active_switch_for_locale_rules() {
        let root = make_temp_dir("domain");
        let latent_enum = root.join("AttachDetachStatus.java");
        fs::write(
            &latent_enum,
            r#"
public enum AttachDetachStatus {
    OK(false),
    ATTACH_ERR_EMPTY(false),
    DETACH_ERR_MISSING(true);
    void f(AttachDetachStatus status) {
        String op = status.name().split("_")[0].toLowerCase();
    }
}
"#,
        )
        .unwrap();
        let rep_latent =
            domain::check_real_domain_hazard(&[latent_enum], Some("JAVA-YAML-LOCALE-LOWER-001"));
        assert_eq!(rep_latent.hazard, DomainHazardStatus::LatentOnly);
        assert_eq!(rep_latent.inspected_literals, 3);

        let active_switch = root.join("LogFactory.java");
        fs::write(
            &active_switch,
            r#"
class LogFactory {
    void f(String s) {
        switch (s.toUpperCase()) {
            case "DEBUG": break;
            case "INFO": break;
        }
    }
}
"#,
        )
        .unwrap();
        let rep_active =
            domain::check_real_domain_hazard(&[active_switch], Some("JAVA-YAML-LOCALE-UPPER-001"));
        assert_eq!(rep_active.hazard, DomainHazardStatus::ActiveRealDomain);
        assert_eq!(rep_active.matched_literals, vec!["case \"INFO\""]);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runner_verifies_fail_to_pass_and_restores_file() {
        use std::os::unix::fs::PermissionsExt;

        let root = make_temp_dir("e2e");
        let main_dir = root.join("src/main/java/demo");
        fs::create_dir_all(&main_dir).unwrap();
        fs::write(
            root.join("pom.xml"),
            "<project><properties><maven.compiler.release>17</maven.compiler.release></properties></project>",
        )
        .unwrap();

        let target = main_dir.join("LogFactory.java");
        let original = "public class LogFactory {\n  public static void parse(String s) {\n    switch (s.toUpperCase()) { case \"INFO\": break; }\n  }\n}\n";
        fs::write(&target, original).unwrap();
        fs::write(
            main_dir.join("Main.java"),
            "class Main { public static void main(String[] a) { LogFactory.parse(\"info\"); } }\n",
        )
        .unwrap();

        // Create a deterministic stub `riffty` executable that performs the exact fix
        let stub_bin = root.join("stub_riffty.sh");
        fs::write(
            &stub_bin,
            "#!/usr/bin/env sh\nset -e\nFILE=\"$2\"\nsed 's/toUpperCase()/toUpperCase(java.util.Locale.ROOT)/g' \"$FILE\" > \"$FILE.tmp\" && mv \"$FILE.tmp\" \"$FILE\"\n",
        )
        .unwrap();
        fs::set_permissions(&stub_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let req = VerifyRequest {
            repo_root: root.clone(),
            targets: vec![PathBuf::from("src/main/java/demo/LogFactory.java")],
            symbol: Some("parse".to_string()),
            rule_id: Some("JAVA-YAML-LOCALE-UPPER-001".to_string()),
            rules_path: None,
            repro_cmd: Some("grep -q 'Locale.ROOT' src/main/java/demo/LogFactory.java".to_string()),
            upstream_test_cmd: Some("true".to_string()),
            riffty_bin: Some(stub_bin),
            restore_after: true,
            patch_file: None,
            docker_container: None,
        };

        let report = run_verification(&req).expect("verification should succeed");
        assert_eq!(report.priority, PriorityTier::P0);
        assert_eq!(report.verdict, Verdict::ConfirmedProductionBug);
        assert_eq!(
            report.gate1_reachability.classification,
            ReachabilityClass::ProdReachable
        );
        assert_eq!(report.gate3_pre_fix_repro.status, GateStatus::Pass);
        assert_eq!(report.gate4_deterministic_fix.status, GateStatus::Pass);
        assert_eq!(report.gate5_upstream_regression.status, GateStatus::Pass);

        // Verify `--restore` left the target file untouched
        assert_eq!(fs::read_to_string(&target).unwrap(), original);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rsi_p2_03_verify_patch_local_and_docker_exec_4_step_and_restore() {
        use std::os::unix::fs::PermissionsExt;

        let root = make_temp_dir("patch_docker");
        let container_dir = root.join("container_repo");
        fs::create_dir_all(&container_dir).unwrap();

        let original = "def calc(x):\n    return x + 1\n";
        let fixed = "def calc(x):\n    return x + 2\n";
        fs::write(container_dir.join("app.py"), original).unwrap();

        let patch_path = root.join("fix.patch");
        let patch_content = "\
--- a/app.py
+++ b/app.py
@@ -1,2 +1,2 @@
 def calc(x):
-    return x + 1
+    return x + 2
";
        fs::write(&patch_path, patch_content).unwrap();

        // 1. Local `--patch` verification + restore
        let req_local = VerifyRequest {
            repo_root: container_dir.clone(),
            targets: vec![], // auto-derived from patch headers
            symbol: None,
            rule_id: None,
            rules_path: None,
            repro_cmd: Some("grep -q 'return x + 2' app.py".to_string()),
            upstream_test_cmd: Some("grep -q 'def calc' app.py".to_string()),
            riffty_bin: None,
            restore_after: true,
            patch_file: Some(patch_path.clone()),
            docker_container: None,
        };
        let rep_local = run_verification(&req_local).expect("local patch verify ok");
        assert_eq!(rep_local.priority, PriorityTier::P0);
        assert_eq!(rep_local.gate3_pre_fix_repro.status, GateStatus::Pass);
        assert_eq!(rep_local.gate4_deterministic_fix.status, GateStatus::Pass);
        assert_eq!(rep_local.gate5_upstream_regression.status, GateStatus::Pass);
        assert_eq!(
            fs::read_to_string(container_dir.join("app.py")).unwrap(),
            original,
            "local --restore must revert patched file"
        );

        // 2. Docker `--docker-container` + `--patch` via stub docker binary + restore
        let fake_docker = root.join("fake_docker.sh");
        let script = format!(
            "#!/usr/bin/env sh\nset -e\n# Args: exec [-i] <cid> sh -c <cmd>\nshift\nif [ \"$1\" = \"-i\" ]; then shift; fi\nCID=\"$1\"; shift\nif [ \"$CID\" != \"test-ctr-123\" ]; then exit 99; fi\ncd \"{}\"\nexec \"$@\"\n",
            container_dir.display()
        );
        fs::write(&fake_docker, script).unwrap();
        fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

        // Reject invalid container IDs (flag injection)
        assert!(runner::validate_docker_container_id("--privileged").is_err());
        assert!(runner::validate_docker_container_id("ctr;rm -rf /").is_err());
        assert!(runner::validate_docker_container_id("test-ctr-123").is_ok());

        unsafe {
            std::env::set_var("RIFFTY_DOCKER_BIN", &fake_docker);
        }
        let req_docker = VerifyRequest {
            repo_root: root.join("nonexistent_host_dir"),
            targets: vec![],
            symbol: None,
            rule_id: None,
            rules_path: None,
            repro_cmd: Some("grep -q 'return x + 2' app.py".to_string()),
            upstream_test_cmd: Some("grep -q 'def calc' app.py".to_string()),
            riffty_bin: None,
            restore_after: true,
            patch_file: Some(patch_path.clone()),
            docker_container: Some("test-ctr-123".to_string()),
        };
        let rep_docker = run_verification(&req_docker).expect("docker patch verify ok");
        unsafe {
            std::env::remove_var("RIFFTY_DOCKER_BIN");
        }
        assert_eq!(rep_docker.priority, PriorityTier::P0);
        assert_eq!(rep_docker.gate3_pre_fix_repro.status, GateStatus::Pass);
        assert_eq!(rep_docker.gate4_deterministic_fix.status, GateStatus::Pass);
        assert_eq!(
            rep_docker.gate5_upstream_regression.status,
            GateStatus::Pass
        );
        assert_eq!(rep_docker.targets, vec!["app.py"]);
        // Verify container file was restored back to original after 4-step verification
        let final_content = fs::read_to_string(container_dir.join("app.py")).unwrap();
        assert_eq!(final_content, original);
        assert_ne!(final_content, fixed);

        let _ = fs::remove_dir_all(&root);
    }
}
