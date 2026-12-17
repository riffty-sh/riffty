use std::path::Path;

use riffty_adapter_refaster::RefasterYamlRule;
use riffty_adapter_rust_fast::RustFastAnalyzer;
use riffty_core::{
    AnalysisTier, Applicability, FileId, Language, WorkspaceFile,
};
use riffty_pipeline::{AnalyzerRegistry, PipelineConfig, WorkspaceOrchestrator};

fn run_rust_orchestrator(
    source: &str,
    refaster_rules: Vec<RefasterYamlRule>,
    apply_safe: bool,
) -> (String, usize, AnalysisTier) {
    let mut registry = AnalyzerRegistry::new();
    registry.register(RustFastAnalyzer::with_refaster_rules(refaster_rules));
    let orch = WorkspaceOrchestrator {
        registry: &registry,
    };
    let files = vec![WorkspaceFile {
        file_id: FileId(0),
        path: Path::new("src/lib.rs").to_path_buf(),
        relative_path: "src/lib.rs".to_string(),
        source: source.to_string(),
    }];
    let cfg = PipelineConfig {
        max_passes: 5,
        apply_fixes: apply_safe,
        allow_unsafe_fixes: false,
    };
    let out = orch
        .run(Path::new("."), &files, &[], cfg, None)
        .expect("rust orchestrator run");
    let rust_prov = out
        .provenance
        .iter()
        .find(|p| p.language == Language::Rust)
        .expect("rust provenance");
    let final_src = out.files[0].final_source.clone();
    (final_src, out.files[0].remaining_diagnostics.len(), rust_prov.tier)
}

#[test]
fn rust_safe_fix_is_idempotent_across_two_passes_and_preserves_multibyte_utf8() {
    let src = "\
// Comentário com acentuação e emoji 🚀 — byte offsets devem ser exatos!
pub fn build_client() {
    let _c = reqwest::Client::builder().danger_accept_invalid_certs(true);
    let _d = std::env::temp_dir().join(\"fixed-dir\");
}
";
    let yaml = r#"
rules:
  - id: CONF-RS-TMP-001
    language: rust
    name: conf-tmp
    severity: error
    applicability: safe
    message: "Use tempfile::tempdir()"
    pattern: 'std::env::temp_dir().join($NAME)'
    replace: 'tempfile::tempdir()'
"#;
    let rules1 = RefasterYamlRule::rust_rules_from_str(yaml).unwrap();
    let (pass1_src, _diags1, tier) = run_rust_orchestrator(src, rules1, true);
    assert_eq!(tier, AnalysisTier::Tier1Syntactic);
    assert!(pass1_src.contains("Comentário com acentuação e emoji 🚀"));
    assert!(pass1_src.contains("danger_accept_invalid_certs(false)"));
    assert!(pass1_src.contains("tempfile::tempdir()"));

    // Pass 2 must be a strict 0-diff no-op (idempotency)
    let rules2 = RefasterYamlRule::rust_rules_from_str(yaml).unwrap();
    let (pass2_src, diags2, _) = run_rust_orchestrator(&pass1_src, rules2, true);
    assert_eq!(pass2_src, pass1_src, "Rust autofix must be idempotent");
    assert_eq!(diags2, 0, "Expected 0 remaining diagnostics after fix");
}

#[test]
fn rust_architecture_enforces_forbidden_crate_edges() {
    use riffty_core::architecture::{ArchForbidRule, ArchitectureConfig};
    use riffty_pipeline::architecture::evaluate_workspace_architecture;

    let files = vec![WorkspaceFile {
        file_id: FileId(0),
        path: Path::new("src/domain/order.rs").to_path_buf(),
        relative_path: "src/domain/order.rs".to_string(),
        source: "use crate::infra::db::Pool;\npub struct Order;\n".to_string(),
    }];
    let cfg = ArchitectureConfig {
        forbid: vec![ArchForbidRule {
            id: "ARCH-RS-001".to_string(),
            from: "src::domain::*".to_string(),
            target: vec!["crate::infra::*".to_string()],
            message: Some("Domain must not depend on infra".to_string()),
        }],
        ..ArchitectureConfig::default()
    };
    let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
    assert_eq!(diags.len(), 1);
    assert_eq!(diags[0].rule_id, "ARCH-RS-001");
    assert!(diags[0].fix.is_none() || diags[0].fix.as_ref().unwrap().applicability == Applicability::ManualOnly);
}
