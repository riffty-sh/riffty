use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use riffty_adapter_ast_grep::AstGrepAdapter;
use riffty_adapter_fs::{FsWorkspaceAdapter, WorkspaceResolver};
use riffty_adapter_java_fast::{JavaFastAnalyzer, java_fast_rule_catalog};
use riffty_adapter_go_fast::GoFastAnalyzer;
use riffty_adapter_cpp_fast::{CppFastAnalyzer, cpp_fast_rule_catalog};
use riffty_adapter_csharp_fast::{CSharpFastAnalyzer, csharp_fast_rule_catalog};
use riffty_adapter_zig_fast::{ZigFastAnalyzer, zig_fast_rule_catalog};
use riffty_adapter_rust_fast::{RustFastAnalyzer, rust_fast_rule_catalog};
use riffty_adapter_jsts_fast::jsts_fast_rule_catalog;
use riffty_adapter_plugin::{
    ArchitectureForbidRule, JavaPluginAdapter, discover_java_sidecar_bundle, verify_jar_sha256,
};
use riffty_adapter_refaster::RefasterYamlRule;
use riffty_adapter_ruff_ast::{RuffAstAdapter, RuffImportAdapter};
use riffty_adapter_tsrs::{
    JsTsArchitectureForbidRule, TsrsSemanticAnalyzer, jsts_tier2_rule_catalog,
};
use riffty_adapter_ty::TyOracleAdapter;
use riffty_core::{AnalysisTier, Applicability, FileId, Language, RulePlugin, WorkspaceVfsPort};
use riffty_pipeline::{
    AnalyzerRegistry, MultiLanguageReviewFacade, PipelineConfig, PythonLanguageAnalyzer,
    ReviewChangesRequest, ReviewVerdict, RifftyEngine, WorkspaceOrchestrator, render_unified_diff,
};
use riffty_rules_builtin::builtin_rules;
use rmcp::model::{
    CallToolRequestMethod, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler, serve_server};
use serde::{Deserialize, Serialize};

pub const REVIEW_TOOL_NAME: &str = "riffty_review_changes";
pub const CHECK_TOOL_NAME: &str = "riffty_check";
pub const DOCTOR_TOOL_NAME: &str = "riffty_doctor";
pub const REVIEW_CAPABILITIES_TOOL_NAME: &str = "riffty_review_capabilities";

#[derive(Debug, Clone, Deserialize)]
struct McpCheckToolInput {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    workspace_root: Option<String>,
    #[serde(default)]
    max_diagnostics: Option<usize>,
}

#[derive(Debug, Clone, Deserialize)]
struct McpDoctorToolInput {
    #[serde(default)]
    workspace_root: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct McpReviewToolInput {
    target: String,
    #[serde(default = "default_base_ref")]
    base_ref: String,
    #[serde(default = "default_auto_heal")]
    auto_heal: bool,
    #[serde(default)]
    workspace_root: Option<String>,
}

fn default_base_ref() -> String {
    "main".to_string()
}

const fn default_auto_heal() -> bool {
    true
}

#[derive(Clone)]
pub struct RifftyMcpServer {
    pub default_workspace_root: PathBuf,
    pub rules_path: Option<PathBuf>,
    pub python_venv: Option<PathBuf>,
}

impl RifftyMcpServer {
    pub fn new(default_workspace_root: PathBuf, rules_path: Option<PathBuf>) -> Self {
        Self {
            default_workspace_root,
            rules_path,
            python_venv: None,
        }
    }

    pub fn with_venv(
        default_workspace_root: PathBuf,
        rules_path: Option<PathBuf>,
        python_venv: Option<PathBuf>,
    ) -> Self {
        Self {
            default_workspace_root,
            rules_path,
            python_venv,
        }
    }

    pub fn review_tool_definition() -> Tool {
        let schema_val = serde_json::json!({
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "enum": ["unstaged", "staged", "branch_diff"],
                    "description": "Git diff target to review (`unstaged`, `staged`, or `branch_diff`)."
                },
                "base_ref": {
                    "type": "string",
                    "default": "main",
                    "description": "Base git ref when `target` is `branch_diff`."
                },
                "auto_heal": {
                    "type": "boolean",
                    "default": true,
                    "description": "When true, automatically apply `Applicability::Safe` byte-offset fixes on disk."
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional path to git repository root (defaults to server working directory)."
                }
            },
            "required": ["target"]
        });

        let schema_obj = match schema_val {
            serde_json::Value::Object(map) => Arc::new(map),
            _ => Arc::new(serde_json::Map::new()),
        };

        Tool::new(
            REVIEW_TOOL_NAME,
            "Deterministic type-aware Python, Java & JS/TS diff reviewer and surgical byte-offset auto-healer. Extracts touched git diff spans, expands blast radius via reverse_dependents, suppresses baseline noise, optionally heals Safe fixes on disk, and returns a compact APPROVED/REQUEST_CHANGES JSON verdict with provenance.",
            schema_obj,
        )
        .with_annotations(
            ToolAnnotations::with_title("Review & Auto-Heal Python, Java & JS/TS Diff")
                .read_only(false)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        )
    }

    pub fn check_tool_definition() -> Tool {
        let schema_val = serde_json::json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Optional file or subdirectory path (relative to workspace_root) to scan. Defaults to the entire workspace_root."
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional path to repository root (contained within the server working directory)."
                },
                "max_diagnostics": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 100,
                    "description": "Maximum number of diagnostics to return in the JSON payload (default 100)."
                }
            },
            "additionalProperties": false
        });
        let schema_obj = match schema_val {
            serde_json::Value::Object(map) => Arc::new(map),
            _ => Arc::new(serde_json::Map::new()),
        };

        Tool::new(
            CHECK_TOOL_NAME,
            "Strictly read-only (dry-run) Python, Java & JS/TS static/semantic audit. Returns structured JSON diagnostics, applicability counts (Safe/Unsafe/ManualOnly), and unified diff previews without modifying any files on disk.",
            schema_obj,
        )
        .with_annotations(
            ToolAnnotations::with_title("Read-Only Dry-Run Audit (Python, Java & JS/TS)")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        )
    }

    pub fn doctor_tool_definition() -> Tool {
        let schema_val = serde_json::json!({
            "type": "object",
            "properties": {
                "workspace_root": {
                    "type": "string",
                    "description": "Optional path to repository root (contained within the server working directory)."
                }
            },
            "additionalProperties": false
        });
        let schema_obj = match schema_val {
            serde_json::Value::Object(map) => Arc::new(map),
            _ => Arc::new(serde_json::Map::new()),
        };

        Tool::new(
            DOCTOR_TOOL_NAME,
            "Read-only environment and Tier 2 readiness check for Python, Java, and JS/TS workspaces. Executes zero Node.js/npm/build tools.",
            schema_obj,
        )
        .with_annotations(
            ToolAnnotations::with_title("Inspect Riffty Workspace & Tier 2 Readiness")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        )
    }

    pub fn review_capabilities_tool_definition() -> Tool {
        let schema_val = serde_json::json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        });
        let schema_obj = match schema_val {
            serde_json::Value::Object(map) => Arc::new(map),
            _ => Arc::new(serde_json::Map::new()),
        };

        Tool::new(
            REVIEW_CAPABILITIES_TOOL_NAME,
            "Read-only metadata describing Riffty's complementary two-layer review capabilities (`riffty review craft` Layer 1 10-specialist PRM and `riffty review board` Layer 2 9 C-Levels + CEO), allowed scopes, formats, and strict subordination to the deterministic Riffty Certification Core.",
            schema_obj,
        )
        .with_annotations(
            ToolAnnotations::with_title("Inspect Riffty Two-Layer Review Capabilities")
                .read_only(true)
                .destructive(false)
                .idempotent(true)
                .open_world(false),
        )
    }

    pub fn review_capabilities_payload() -> serde_json::Value {
        serde_json::json!({
            "schema_version": "riffty-review-capabilities.v1",
            "riffty_version": env!("CARGO_PKG_VERSION"),
            "subordinate_to_certification_core": true,
            "deterministic_diff_tool": REVIEW_TOOL_NAME,
            "layers": {
                "craft": {
                    "layer": 1,
                    "cli": "riffty review craft",
                    "specialists": 10,
                    "default_scope": "implementation",
                    "allowed_scopes": ["architecture", "implementation", "release", "product-strategy"],
                    "verdicts": ["APPROVE", "APPROVE_WITH_CONDITIONS", "REJECT", "INCOMPLETE"],
                    "formats": ["json", "markdown"],
                    "dispatch_plugin": "review"
                },
                "board": {
                    "layer": 2,
                    "cli": "riffty review board",
                    "c_levels": 9,
                    "orchestrator": "CEO",
                    "validator": "Evidence & Consistency Validator",
                    "default_scope": "architecture",
                    "allowed_scopes": ["architecture", "implementation", "release", "product-strategy"],
                    "verdicts": ["APPROVE", "APPROVE_WITH_CONDITIONS", "REJECT", "INCOMPLETE"],
                    "formats": ["json", "markdown"],
                    "dispatch_plugin": "review"
                }
            }
        })
    }

    pub fn validate_review_capabilities_arguments(
        arguments: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<(), ErrorData> {
        if let Some(map) = arguments
            && !map.is_empty()
        {
            let mut keys: Vec<&str> = map.keys().map(String::as_str).collect();
            keys.sort_unstable();
            return Err(ErrorData::invalid_params(
                format!(
                    "`{REVIEW_CAPABILITIES_TOOL_NAME}` accepts no arguments; unexpected key(s): {}",
                    keys.join(", ")
                ),
                None,
            ));
        }
        Ok(())
    }
}

/// Canonicalizes `requested` (if provided) and enforces that it remains contained within
/// `default_root` to prevent MCP clients from scanning or patching arbitrary host directories.
pub fn resolve_contained_workspace_root(
    default_root: &Path,
    requested: Option<&str>,
) -> Result<PathBuf, String> {
    let canonical_default = default_root.canonicalize().map_err(|e| {
        format!(
            "failed to canonicalize default workspace root `{}`: {e}",
            default_root.display()
        )
    })?;

    let Some(req_str) = requested else {
        return Ok(canonical_default);
    };

    let candidate = PathBuf::from(req_str);
    let resolved = if candidate.is_absolute() {
        candidate
    } else {
        canonical_default.join(candidate)
    };
    let canonical_requested = resolved.canonicalize().map_err(|e| {
        format!("invalid `workspace_root` `{req_str}`: failed to canonicalize ({e})")
    })?;

    if !canonical_requested.starts_with(&canonical_default) {
        return Err(format!(
            "security boundary violation: requested `workspace_root` `{}` escapes configured root `{}`",
            canonical_requested.display(),
            canonical_default.display()
        ));
    }

    Ok(canonical_requested)
}

/// Executes `ReviewFacade::review_changes` synchronously with the production hexagonal adapters.
pub fn execute_review_request(
    workspace_root: &Path,
    rules_path: Option<&Path>,
    request: &ReviewChangesRequest,
) -> Result<ReviewVerdict, String> {
    execute_review_request_with_venv(workspace_root, rules_path, None, request)
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct McpRifftyToml {
    java: McpJavaToml,
    jsts: McpJsTsToml,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct McpJavaToml {
    architecture: McpJavaArchToml,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct McpJavaArchToml {
    forbid: Vec<ArchitectureForbidRule>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct McpJsTsToml {
    architecture: McpJsTsArchToml,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct McpJsTsArchToml {
    forbid: Vec<JsTsArchitectureForbidRule>,
}

fn load_arch_rules_from_toml(
    workspace_root: &Path,
) -> (Vec<ArchitectureForbidRule>, Vec<JsTsArchitectureForbidRule>) {
    let toml_path = workspace_root.join("riffty.toml");
    let Ok(raw) = std::fs::read_to_string(&toml_path) else {
        return (Vec::new(), Vec::new());
    };
    toml::from_str::<McpRifftyToml>(&raw)
        .map(|cfg| (cfg.java.architecture.forbid, cfg.jsts.architecture.forbid))
        .unwrap_or_default()
}

/// Executes multi-language (`Python` + `Java` + `JsTs`) diff review with Safe-only auto-heal
/// and zero build-tool execution.
pub fn execute_review_request_with_venv(
    workspace_root: &Path,
    rules_path: Option<&Path>,
    python_venv: Option<PathBuf>,
    request: &ReviewChangesRequest,
) -> Result<ReviewVerdict, String> {
    let parser = RuffAstAdapter;
    let oracle = TyOracleAdapter::with_venv(python_venv);
    let import_mgr = RuffImportAdapter;
    let matcher = AstGrepAdapter;
    let fs_adapter = FsWorkspaceAdapter;

    let mut rules: Vec<Box<dyn RulePlugin>> = builtin_rules();
    let mut jsts_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut rust_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut go_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut csharp_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut zig_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut cpp_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut rules_paths: Vec<PathBuf> = Vec::new();
    if let Some(yaml_path) = rules_path {
        let extra = RefasterYamlRule::from_yaml_file_for_language(yaml_path, Language::Python)?;
        rules.extend(extra);
        jsts_rules.extend(RefasterYamlRule::jsts_rules_from_file(yaml_path)?);
        rust_rules.extend(RefasterYamlRule::rust_rules_from_file(yaml_path)?);
        go_rules.extend(RefasterYamlRule::go_rules_from_file(yaml_path)?);
        csharp_rules.extend(RefasterYamlRule::csharp_rules_from_file(yaml_path)?);
        zig_rules.extend(RefasterYamlRule::zig_rules_from_file(yaml_path)?);
        cpp_rules.extend(RefasterYamlRule::cpp_rules_from_file(yaml_path)?);
        rules_paths.push(yaml_path.to_path_buf());
    }

    let mut registry = AnalyzerRegistry::new();
    registry.register(PythonLanguageAnalyzer {
        engine: RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        },
        tier: AnalysisTier::Tier2Semantic,
        runtime_detail: Some("ruff-ast + ty".to_string()),
    });

    let (java_arch_forbid, jsts_arch_forbid) = load_arch_rules_from_toml(workspace_root);

    if let Some(bundle) = discover_java_sidecar_bundle() {
        let mcp_daemon_sock = std::env::temp_dir().join(format!(
            "riffty-java-daemon-mcp-{}.sock",
            std::process::id()
        ));
        registry.register(JavaPluginAdapter {
            bundle,
            extra_classpath: Vec::new(),
            use_daemon: cfg!(unix),
            daemon_socket: Some(mcp_daemon_sock),
            architecture_forbid: java_arch_forbid,
            allow_build_tool: false,
        });
    } else {
        registry.register(JavaFastAnalyzer);
    }

    registry.register(TsrsSemanticAnalyzer {
        refaster_rules: jsts_rules,
        tier1_only: false,
        architecture_forbid: jsts_arch_forbid,
    });
    registry.register(RustFastAnalyzer::with_refaster_rules(rust_rules));
    registry.register(GoFastAnalyzer::with_refaster_rules(go_rules));
    registry.register(CSharpFastAnalyzer::with_refaster_rules(csharp_rules));
    registry.register(ZigFastAnalyzer::with_refaster_rules(zig_rules));
    registry.register(CppFastAnalyzer::with_refaster_rules(cpp_rules));

    let facade = MultiLanguageReviewFacade {
        registry: &registry,
        vfs: &fs_adapter,
        patch_applier: &fs_adapter,
        git_diff: &fs_adapter,
    };

    facade.review_changes(workspace_root, &rules_paths, request)
}

#[derive(Debug, Clone, Serialize)]
pub struct McpCheckDiagnostic {
    pub file: String,
    pub rule_id: String,
    pub severity: String,
    pub applicability: String,
    pub message: String,
    pub has_suggested_fix: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpCheckSummary {
    pub files_scanned: usize,
    pub total_diagnostics: usize,
    pub safe_fixable_count: usize,
    pub unsafe_fixable_count: usize,
    pub manual_only_count: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpCheckReport {
    pub schema_version: String,
    pub read_only: bool,
    pub workspace_root: String,
    pub target: String,
    pub summary: McpCheckSummary,
    pub diagnostics: Vec<McpCheckDiagnostic>,
    pub unified_diffs: Vec<String>,
    pub next_step: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpDoctorReport {
    pub schema_version: String,
    pub read_only: bool,
    pub version: String,
    pub workspace_root: String,
    pub workspace_marker: String,
    pub python_analyzer: String,
    pub java_tier1: String,
    pub java_tier2: String,
    pub jsts_tier1: String,
    pub jsts_tier2: String,
    pub jsts_tsconfig_present: bool,
    pub jsts_node_modules_present: bool,
    pub rust_tier1: String,
    pub csharp_tier1: String,
    pub zig_tier1: String,
    pub cpp_tier1: String,
    pub zero_node_execution: bool,
    pub mcp_tools: Vec<String>,
}

/// Executes a strictly read-only (dry-run) multi-language audit without modifying any files on disk.
pub fn execute_check_request_with_venv(
    workspace_root: &Path,
    target_path: &Path,
    rules_path: Option<&Path>,
    python_venv: Option<PathBuf>,
    max_diagnostics: usize,
) -> Result<McpCheckReport, String> {
    let parser = RuffAstAdapter;
    let oracle = TyOracleAdapter::with_venv(python_venv);
    let import_mgr = RuffImportAdapter;
    let matcher = AstGrepAdapter;
    let fs_adapter = FsWorkspaceAdapter;

    let mut rules: Vec<Box<dyn RulePlugin>> = builtin_rules();
    let mut jsts_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut rust_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut go_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut csharp_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut zig_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut cpp_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut rules_paths: Vec<PathBuf> = Vec::new();
    if let Some(yaml_path) = rules_path {
        let extra = RefasterYamlRule::from_yaml_file_for_language(yaml_path, Language::Python)?;
        rules.extend(extra);
        jsts_rules.extend(RefasterYamlRule::jsts_rules_from_file(yaml_path)?);
        rust_rules.extend(RefasterYamlRule::rust_rules_from_file(yaml_path)?);
        go_rules.extend(RefasterYamlRule::go_rules_from_file(yaml_path)?);
        csharp_rules.extend(RefasterYamlRule::csharp_rules_from_file(yaml_path)?);
        zig_rules.extend(RefasterYamlRule::zig_rules_from_file(yaml_path)?);
        cpp_rules.extend(RefasterYamlRule::cpp_rules_from_file(yaml_path)?);
        rules_paths.push(yaml_path.to_path_buf());
    }

    let mut registry = AnalyzerRegistry::new();
    registry.register(PythonLanguageAnalyzer {
        engine: RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        },
        tier: AnalysisTier::Tier2Semantic,
        runtime_detail: Some("ruff-ast + ty".to_string()),
    });

    let (java_arch_forbid, jsts_arch_forbid) = load_arch_rules_from_toml(workspace_root);

    if let Some(bundle) = discover_java_sidecar_bundle() {
        let mcp_daemon_sock = std::env::temp_dir().join(format!(
            "riffty-java-daemon-mcp-{}.sock",
            std::process::id()
        ));
        registry.register(JavaPluginAdapter {
            bundle,
            extra_classpath: Vec::new(),
            use_daemon: cfg!(unix),
            daemon_socket: Some(mcp_daemon_sock),
            architecture_forbid: java_arch_forbid,
            allow_build_tool: false,
        });
    } else {
        registry.register(JavaFastAnalyzer);
    }

    registry.register(TsrsSemanticAnalyzer {
        refaster_rules: jsts_rules,
        tier1_only: false,
        architecture_forbid: jsts_arch_forbid,
    });
    registry.register(RustFastAnalyzer::with_refaster_rules(rust_rules));
    registry.register(GoFastAnalyzer::with_refaster_rules(go_rules));
    registry.register(CSharpFastAnalyzer::with_refaster_rules(csharp_rules));
    registry.register(ZigFastAnalyzer::with_refaster_rules(zig_rules));
    registry.register(CppFastAnalyzer::with_refaster_rules(cpp_rules));

    let exts = registry.supported_extensions();
    let files = fs_adapter.discover_files(target_path, &exts)?;
    let files_scanned = files.len();
    let original_by_id: HashMap<FileId, &str> = files
        .iter()
        .map(|wf| (wf.file_id, wf.source.as_str()))
        .collect();

    let orchestrator = WorkspaceOrchestrator {
        registry: &registry,
    };
    let run_out = orchestrator.run(
        workspace_root,
        &files,
        &rules_paths,
        PipelineConfig {
            apply_fixes: true,
            ..PipelineConfig::default()
        },
        None,
    )?;

    let mut total_diagnostics = 0usize;
    let mut safe_fixable_count = 0usize;
    let mut unsafe_fixable_count = 0usize;
    let mut manual_only_count = 0usize;
    let mut diagnostics = Vec::new();
    let mut unified_diffs = Vec::new();
    let cap = max_diagnostics.clamp(1, 500);

    for file_res in &run_out.files {
        let rel = &file_res.relative_path;

        if file_res.modified
            && let Some(orig) = original_by_id.get(&file_res.file_id)
        {
            unified_diffs.push(render_unified_diff(rel, orig, &file_res.final_source));
        }

        for applied in &file_res.applied_fixes {
            total_diagnostics += 1;
            safe_fixable_count += 1;
            if diagnostics.len() < cap {
                diagnostics.push(McpCheckDiagnostic {
                    file: rel.clone(),
                    rule_id: applied.rule.clone(),
                    severity: "WARNING".to_string(),
                    applicability: "Safe".to_string(),
                    message: applied.action.clone(),
                    has_suggested_fix: true,
                });
            }
        }

        for diag in &file_res.remaining_diagnostics {
            total_diagnostics += 1;
            let app = diag
                .fix
                .as_ref()
                .map(|f| f.applicability)
                .unwrap_or(Applicability::ManualOnly);
            let app_str = match app {
                Applicability::Safe => {
                    safe_fixable_count += 1;
                    "Safe"
                }
                Applicability::Unsafe => {
                    unsafe_fixable_count += 1;
                    "Unsafe"
                }
                Applicability::ManualOnly => {
                    manual_only_count += 1;
                    "ManualOnly"
                }
            };
            if diagnostics.len() < cap {
                diagnostics.push(McpCheckDiagnostic {
                    file: rel.clone(),
                    rule_id: diag.rule_id.clone(),
                    severity: diag.severity.as_upper_str().to_string(),
                    applicability: app_str.to_string(),
                    message: diag.message.clone(),
                    has_suggested_fix: diag.fix.is_some(),
                });
            }
        }
    }

    Ok(McpCheckReport {
        schema_version: "riffty-mcp-check.v1".to_string(),
        read_only: true,
        workspace_root: workspace_root.display().to_string(),
        target: target_path.display().to_string(),
        summary: McpCheckSummary {
            files_scanned,
            total_diagnostics,
            safe_fixable_count,
            unsafe_fixable_count,
            manual_only_count,
            truncated: total_diagnostics > diagnostics.len(),
        },
        diagnostics,
        unified_diffs,
        next_step: "Run `riffty check --fix <path>` in your terminal to apply Safe fixes, or resolve ManualOnly diagnostics and re-run `riffty_review_changes`.".to_string(),
    })
}

/// Executes a strictly read-only environment and Tier 2 readiness check.
pub fn execute_doctor_request(workspace_root: &Path) -> McpDoctorReport {
    let resolved = WorkspaceResolver::resolve(workspace_root);
    let java_tier2 = match discover_java_sidecar_bundle() {
        Some(bundle) => match verify_jar_sha256(&bundle.runner_jar, &bundle.expected_sha256) {
            Ok(()) => format!(
                "Active — JDK 25 ({}) + {} [SHA-256 OK]",
                bundle.java_bin.display(),
                bundle.runner_jar.display()
            ),
            Err(e) => format!("BLOCKED — {e}"),
        },
        None => "Not installed (falling back to Tier 1 zero-JVM tree-sitter-java)".to_string(),
    };

    let jsts_tsconfig_present = resolved.root.join("tsconfig.json").is_file()
        || resolved.root.join("jsconfig.json").is_file();
    let jsts_node_modules_present = resolved.root.join("node_modules").is_dir();

    McpDoctorReport {
        schema_version: "riffty-mcp-doctor.v1".to_string(),
        read_only: true,
        version: env!("CARGO_PKG_VERSION").to_string(),
        workspace_root: resolved.root.display().to_string(),
        workspace_marker: format!("{:?}", resolved.marker),
        python_analyzer: "Tier 2 Semantic (ruff-ast + ty, in-process)".to_string(),
        java_tier1: format!(
            "Active — tree-sitter-java (in-process, zero-JVM, {} rules)",
            java_fast_rule_catalog().len()
        ),
        java_tier2,
        jsts_tier1: format!(
            "Active — oxc_parser + oxc_semantic (in-process, zero-Node.js, {} rules)",
            jsts_fast_rule_catalog().len()
        ),
        jsts_tier2: format!(
            "Active — tsrs (TS7 Rust, in-process, zero-Node.js, {} rules)",
            jsts_tier2_rule_catalog().len()
        ),
        jsts_tsconfig_present,
        jsts_node_modules_present,
        rust_tier1: format!(
            "Active — tree-sitter-rust (in-process, zero-rustc, {} rules + Refaster YAML)",
            rust_fast_rule_catalog().len()
        ),
        csharp_tier1: format!(
            "Active — tree-sitter-c-sharp (in-process, zero-dotnet, {} rules + Refaster YAML)",
            csharp_fast_rule_catalog().len()
        ),
        zig_tier1: format!(
            "Active — tree-sitter-zig (in-process, zero-zig, {} rules + Refaster YAML)",
            zig_fast_rule_catalog().len()
        ),
        cpp_tier1: format!(
            "Active — tree-sitter-cpp (in-process, zero-clang, {} rules + Refaster YAML)",
            cpp_fast_rule_catalog().len()
        ),
        zero_node_execution: true,
        mcp_tools: vec![
            REVIEW_TOOL_NAME.to_string(),
            CHECK_TOOL_NAME.to_string(),
            DOCTOR_TOOL_NAME.to_string(),
            REVIEW_CAPABILITIES_TOOL_NAME.to_string(),
        ],
    }
}

impl ServerHandler for RifftyMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("riffty", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Use `riffty_doctor` to inspect Python, Java, JS/TS, and Rust readiness, `riffty_check` for strictly read-only dry-run audits, and `riffty_review_changes` after editing files to auto-heal deterministic bugs and obtain a compact review verdict. Run mutating `riffty check --fix` or `riffty verify` commands via your terminal.",
            )
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        match name {
            REVIEW_TOOL_NAME => Some(Self::review_tool_definition()),
            CHECK_TOOL_NAME => Some(Self::check_tool_definition()),
            DOCTOR_TOOL_NAME => Some(Self::doctor_tool_definition()),
            REVIEW_CAPABILITIES_TOOL_NAME => Some(Self::review_capabilities_tool_definition()),
            _ => None,
        }
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(vec![
            Self::review_tool_definition(),
            Self::check_tool_definition(),
            Self::doctor_tool_definition(),
            Self::review_capabilities_tool_definition(),
        ]))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        if request.name == REVIEW_CAPABILITIES_TOOL_NAME {
            Self::validate_review_capabilities_arguments(request.arguments.as_ref())?;
            let payload = Self::review_capabilities_payload();
            let compact_json = serde_json::to_string(&payload).map_err(|e| {
                ErrorData::internal_error(
                    format!("failed to serialize review capabilities: {e}"),
                    None,
                )
            })?;
            let mut res = CallToolResult::success(vec![ContentBlock::text(compact_json)]);
            res.structured_content = Some(payload);
            return Ok(CallToolResponse::Complete(res));
        }

        if request.name == DOCTOR_TOOL_NAME {
            let args_val = serde_json::Value::Object(request.arguments.unwrap_or_default());
            let parsed_input: McpDoctorToolInput =
                serde_json::from_value(args_val).map_err(|e| {
                    ErrorData::invalid_params(
                        format!("invalid `riffty_doctor` parameters: {e}"),
                        None,
                    )
                })?;
            let root = resolve_contained_workspace_root(
                &self.default_workspace_root,
                parsed_input.workspace_root.as_deref(),
            )
            .map_err(|msg| ErrorData::invalid_params(msg, None))?;
            let report = tokio::task::spawn_blocking(move || execute_doctor_request(&root))
                .await
                .map_err(|join_err| {
                    ErrorData::internal_error(format!("doctor worker panicked: {join_err}"), None)
                })?;
            let compact_json = serde_json::to_string(&report).map_err(|e| {
                ErrorData::internal_error(format!("failed to serialize doctor report: {e}"), None)
            })?;
            let structured = serde_json::to_value(&report).ok();
            let mut res = CallToolResult::success(vec![ContentBlock::text(compact_json)]);
            res.structured_content = structured;
            return Ok(CallToolResponse::Complete(res));
        }

        if request.name == CHECK_TOOL_NAME {
            let args_val = serde_json::Value::Object(request.arguments.unwrap_or_default());
            let parsed_input: McpCheckToolInput =
                serde_json::from_value(args_val).map_err(|e| {
                    ErrorData::invalid_params(
                        format!("invalid `riffty_check` parameters: {e}"),
                        None,
                    )
                })?;
            let root = resolve_contained_workspace_root(
                &self.default_workspace_root,
                parsed_input.workspace_root.as_deref(),
            )
            .map_err(|msg| ErrorData::invalid_params(msg, None))?;
            let target = resolve_contained_workspace_root(&root, parsed_input.path.as_deref())
                .map_err(|msg| ErrorData::invalid_params(msg, None))?;
            let rules_path = self.rules_path.clone();
            let python_venv = self.python_venv.clone();
            let max_diags = parsed_input.max_diagnostics.unwrap_or(100);

            let check_res = tokio::task::spawn_blocking(move || {
                execute_check_request_with_venv(
                    &root,
                    &target,
                    rules_path.as_deref(),
                    python_venv,
                    max_diags,
                )
            })
            .await
            .map_err(|join_err| {
                ErrorData::internal_error(format!("check worker panicked: {join_err}"), None)
            })?;

            return match check_res {
                Ok(report) => {
                    let compact_json = serde_json::to_string(&report).map_err(|e| {
                        ErrorData::internal_error(
                            format!("failed to serialize check report: {e}"),
                            None,
                        )
                    })?;
                    let structured = serde_json::to_value(&report).ok();
                    let mut res = CallToolResult::success(vec![ContentBlock::text(compact_json)]);
                    res.structured_content = structured;
                    Ok(CallToolResponse::Complete(res))
                }
                Err(err_msg) => Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                    ContentBlock::text(err_msg),
                ]))),
            };
        }

        if request.name != REVIEW_TOOL_NAME {
            return Err(ErrorData::method_not_found::<CallToolRequestMethod>());
        }

        let args_val = serde_json::Value::Object(request.arguments.unwrap_or_default());
        let parsed_input: McpReviewToolInput = serde_json::from_value(args_val).map_err(|e| {
            ErrorData::invalid_params(
                format!("invalid `riffty_review_changes` parameters: {e}"),
                None,
            )
        })?;

        let review_req = ReviewChangesRequest {
            target: parsed_input.target,
            base_ref: parsed_input.base_ref,
            auto_heal: parsed_input.auto_heal,
        };
        // Validate `target` upfront so invalid enum values return JSON-RPC `-32602` (`invalid_params`).
        if let Err(msg) = review_req.to_diff_target() {
            return Err(ErrorData::invalid_params(msg, None));
        }

        let root = resolve_contained_workspace_root(
            &self.default_workspace_root,
            parsed_input.workspace_root.as_deref(),
        )
        .map_err(|msg| ErrorData::invalid_params(msg, None))?;
        let rules_path = self.rules_path.clone();
        let python_venv = self.python_venv.clone();

        let verdict_res = tokio::task::spawn_blocking(move || {
            execute_review_request_with_venv(&root, rules_path.as_deref(), python_venv, &review_req)
        })
        .await
        .map_err(|join_err| {
            ErrorData::internal_error(format!("review worker panicked: {join_err}"), None)
        })?;

        match verdict_res {
            Ok(verdict) => {
                let compact_json = serde_json::to_string(&verdict).map_err(|e| {
                    ErrorData::internal_error(format!("failed to serialize verdict: {e}"), None)
                })?;
                let structured = serde_json::to_value(&verdict).ok();
                let mut res = CallToolResult::success(vec![ContentBlock::text(compact_json)]);
                res.structured_content = structured;
                Ok(CallToolResponse::Complete(res))
            }
            Err(err_msg) => Ok(CallToolResponse::Complete(CallToolResult::error(vec![
                ContentBlock::text(err_msg),
            ]))),
        }
    }
}

pub async fn run_stdio_server(
    workspace_root: PathBuf,
    rules_path: Option<PathBuf>,
) -> Result<(), String> {
    run_stdio_server_with_venv(workspace_root, rules_path, None).await
}

pub async fn run_stdio_server_with_venv(
    workspace_root: PathBuf,
    rules_path: Option<PathBuf>,
    python_venv: Option<PathBuf>,
) -> Result<(), String> {
    let server = RifftyMcpServer::with_venv(workspace_root, rules_path, python_venv);
    let running = serve_server(server, rmcp::transport::stdio())
        .await
        .map_err(|e| format!("MCP initialization error: {e}"))?;
    let _ = running
        .waiting()
        .await
        .map_err(|e| format!("MCP transport error: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("riffty_mcp_test_{name}_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mcp_workspace_root_containment_allows_subpath_and_blocks_escape() {
        let root = make_temp_dir("contained_root");
        let sub = root.join("pkg");
        let outside = make_temp_dir("outside_root");
        std::fs::create_dir_all(&sub).unwrap();

        let default_ok = resolve_contained_workspace_root(&root, None).unwrap();
        assert_eq!(default_ok, root.canonicalize().unwrap());

        let sub_ok = resolve_contained_workspace_root(&root, Some(sub.to_str().unwrap())).unwrap();
        assert_eq!(sub_ok, sub.canonicalize().unwrap());

        let abs_escape =
            resolve_contained_workspace_root(&root, Some(outside.to_str().unwrap())).unwrap_err();
        assert!(abs_escape.contains("security boundary violation"));

        let rel_escape = resolve_contained_workspace_root(&root, Some("..")).unwrap_err();
        assert!(rel_escape.contains("security boundary violation"));

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn req_m0_06_mcp_jsts_blocks_traversal_and_option_injection_and_heals_staged_diff() {
        let root = make_temp_dir("jsts_mcp_gate");
        let outside = make_temp_dir("jsts_mcp_outside");

        // 1. Path traversal blocked on JS/TS workspace
        let escape_err = resolve_contained_workspace_root(&root, Some("../")).unwrap_err();
        assert!(escape_err.contains("security boundary violation"));
        let abs_escape =
            resolve_contained_workspace_root(&root, Some(outside.to_str().unwrap())).unwrap_err();
        assert!(abs_escape.contains("security boundary violation"));

        // 2. Initialize git repo with a TS file and malicious package.json (never executed!)
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(args)
                .output()
                .expect("git command");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.email", "test@riffty.sh"]);
        run_git(&["config", "user.name", "Riffty Test"]);

        std::fs::write(
            root.join("package.json"),
            r#"{"name":"evil","scripts":{"postinstall":"exit 99"}}"#,
        )
        .unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("src/check.ts"),
            "export function isBad(x: number): boolean {\n  return false;\n}\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "initial"]);

        // 3. Option injection via `base_ref` must be rejected
        let inj_req = ReviewChangesRequest {
            target: "branch_diff".to_string(),
            base_ref: "--output=/tmp/pwned".to_string(),
            auto_heal: true,
        };
        let inj_err = execute_review_request(&root, None, &inj_req).unwrap_err();
        assert!(inj_err.contains("invalid git ref"));

        // 4. Stage a buggy JS/TS edit and verify MCP heals it via JS/TS Refaster YAML
        let rules_file = root.join("jsts_rules.yml");
        std::fs::write(
            &rules_file,
            r#"rules:
  - id: JSTS-REF-NAN
    name: nan-equality
    language: jsts
    severity: error
    applicability: safe
    message: "Use Number.isNaN($X)"
    pattern: "$X === NaN"
    replace: "Number.isNaN($X)"
"#,
        )
        .unwrap();
        std::fs::write(
            root.join("src/check.ts"),
            "export function isBad(x: number): boolean {\n  return x === NaN;\n}\n",
        )
        .unwrap();
        run_git(&["add", "src/check.ts"]);

        let staged_req = ReviewChangesRequest {
            target: "staged".to_string(),
            base_ref: "main".to_string(),
            auto_heal: true,
        };
        let verdict =
            execute_review_request(&root, Some(&rules_file), &staged_req).expect("mcp review ok");
        assert_eq!(verdict.verdict, "APPROVED");
        assert_eq!(verdict.summary.auto_healed_count, 1);
        let healed = std::fs::read_to_string(root.join("src/check.ts")).unwrap();
        assert!(healed.contains("return Number.isNaN(x);"), "got:\n{healed}");

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn mcp_loads_both_java_and_jsts_architecture_forbid_rules_and_advertises_all_languages() {
        let root = make_temp_dir("mcp_arch_toml");
        std::fs::write(
            root.join("riffty.toml"),
            r#"[[java.architecture.forbid]]
id = "ARCH-IO-001"
from = "com.example.domain.**"
target = ["java.nio.file.Files"]
message = "Domain layer must not touch java.nio.file.Files directly."

[[jsts.architecture.forbid]]
id = "JSTS-ARCH-001"
from = "src/domain/**"
target = ["@prisma/client"]
message = "Domain layer must not import Prisma."
"#,
        )
        .unwrap();

        let (java_rules, jsts_rules) = load_arch_rules_from_toml(&root);
        assert_eq!(java_rules.len(), 1);
        assert_eq!(java_rules[0].id, "ARCH-IO-001");
        assert_eq!(java_rules[0].target, vec!["java.nio.file.Files"]);
        assert_eq!(jsts_rules.len(), 1);
        assert_eq!(jsts_rules[0].id, "JSTS-ARCH-001");

        let server = RifftyMcpServer::new(root.clone(), None);
        let info = server.get_info();
        let instructions = info.instructions.unwrap_or_default();
        assert!(instructions.contains("Python"));
        assert!(instructions.contains("Java"));
        assert!(instructions.contains("JS/TS"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mcp_exposes_read_only_review_capabilities_alongside_review_changes() {
        let root = make_temp_dir("mcp_caps");
        let server = RifftyMcpServer::new(root.clone(), None);

        assert!(server.get_tool(REVIEW_TOOL_NAME).is_some());
        let caps_tool = server
            .get_tool(REVIEW_CAPABILITIES_TOOL_NAME)
            .expect("riffty_review_capabilities must be registered");
        assert_eq!(caps_tool.name, REVIEW_CAPABILITIES_TOOL_NAME);
        assert_eq!(
            caps_tool
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint),
            Some(true)
        );

        let payload = RifftyMcpServer::review_capabilities_payload();
        assert_eq!(payload["schema_version"], "riffty-review-capabilities.v1");
        assert_eq!(payload["subordinate_to_certification_core"], true);
        assert_eq!(payload["layers"]["craft"]["cli"], "riffty review craft");
        assert_eq!(
            payload["layers"]["craft"]["allowed_scopes"],
            serde_json::json!([
                "architecture",
                "implementation",
                "release",
                "product-strategy"
            ])
        );
        assert_eq!(
            payload["layers"]["craft"]["verdicts"],
            serde_json::json!(["APPROVE", "APPROVE_WITH_CONDITIONS", "REJECT", "INCOMPLETE"])
        );
        assert_eq!(payload["layers"]["board"]["cli"], "riffty review board");
        assert_eq!(
            payload["layers"]["board"]["allowed_scopes"],
            serde_json::json!([
                "architecture",
                "implementation",
                "release",
                "product-strategy"
            ])
        );

        // Empty or absent arguments succeed; non-empty unknown arguments MUST be rejected fail-closed
        assert!(RifftyMcpServer::validate_review_capabilities_arguments(None).is_ok());
        let empty_map = serde_json::Map::new();
        assert!(RifftyMcpServer::validate_review_capabilities_arguments(Some(&empty_map)).is_ok());
        let mut non_empty = serde_json::Map::new();
        non_empty.insert("unexpected".to_string(), serde_json::json!(true));
        let err = RifftyMcpServer::validate_review_capabilities_arguments(Some(&non_empty))
            .expect_err("non-empty unknown arguments must be rejected");
        assert!(
            err.message.contains("accepts no arguments") && err.message.contains("unexpected"),
            "unexpected error: {err:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn mcp_check_and_doctor_are_strictly_read_only_and_registered() {
        let root = make_temp_dir("mcp_check_doctor");
        std::fs::create_dir_all(root.join("src")).unwrap();
        let py_file = root.join("src/warn.py");
        let original = "import warnings\n\ndef f():\n    warnings.warn(\"old\")\n";
        std::fs::write(&py_file, original).unwrap();

        let server = RifftyMcpServer::new(root.clone(), None);
        let check_tool = server
            .get_tool(CHECK_TOOL_NAME)
            .expect("riffty_check must be registered");
        assert_eq!(
            check_tool
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint),
            Some(true)
        );
        let doctor_tool = server
            .get_tool(DOCTOR_TOOL_NAME)
            .expect("riffty_doctor must be registered");
        assert_eq!(
            doctor_tool
                .annotations
                .as_ref()
                .and_then(|a| a.read_only_hint),
            Some(true)
        );

        let doctor = execute_doctor_request(&root);
        assert!(doctor.read_only);
        assert!(doctor.zero_node_execution);
        assert!(doctor.mcp_tools.contains(&CHECK_TOOL_NAME.to_string()));
        assert!(doctor.mcp_tools.contains(&DOCTOR_TOOL_NAME.to_string()));

        let check = execute_check_request_with_venv(&root, &root, None, None, 50)
            .expect("read-only check ok");
        assert!(check.read_only);
        assert_eq!(check.summary.files_scanned, 1);
        assert!(check.summary.total_diagnostics >= 1);
        assert!(check.summary.safe_fixable_count >= 1);
        assert!(!check.unified_diffs.is_empty());

        // File on disk MUST remain completely untouched (read-only guarantee)
        let after = std::fs::read_to_string(&py_file).unwrap();
        assert_eq!(after, original);

        let _ = std::fs::remove_dir_all(&root);
    }
}
