use std::path::{Path, PathBuf};
use std::sync::Arc;

use riffty_adapter_ast_grep::AstGrepAdapter;
use riffty_adapter_fs::FsWorkspaceAdapter;
use riffty_adapter_java_fast::JavaFastAnalyzer;
use riffty_adapter_plugin::{
    ArchitectureForbidRule, JavaPluginAdapter, discover_java_sidecar_bundle,
};
use riffty_adapter_refaster::RefasterYamlRule;
use riffty_adapter_ruff_ast::{RuffAstAdapter, RuffImportAdapter};
use riffty_adapter_tsrs::{JsTsArchitectureForbidRule, TsrsSemanticAnalyzer};
use riffty_adapter_ty::TyOracleAdapter;
use riffty_core::{AnalysisTier, Language, RulePlugin};
use riffty_pipeline::{
    AnalyzerRegistry, MultiLanguageReviewFacade, PythonLanguageAnalyzer, ReviewChangesRequest,
    ReviewVerdict, RifftyEngine,
};
use riffty_rules_builtin::builtin_rules;
use rmcp::model::{
    CallToolRequestMethod, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler, serve_server};
use serde::Deserialize;

pub const REVIEW_TOOL_NAME: &str = "riffty_review_changes";
pub const REVIEW_CAPABILITIES_TOOL_NAME: &str = "riffty_review_capabilities";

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
    let mut rules_paths: Vec<PathBuf> = Vec::new();
    if let Some(yaml_path) = rules_path {
        let extra = RefasterYamlRule::from_yaml_file_for_language(yaml_path, Language::Python)?;
        rules.extend(extra);
        jsts_rules.extend(RefasterYamlRule::jsts_rules_from_file(yaml_path)?);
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

    let facade = MultiLanguageReviewFacade {
        registry: &registry,
        vfs: &fs_adapter,
        patch_applier: &fs_adapter,
        git_diff: &fs_adapter,
    };

    facade.review_changes(workspace_root, &rules_paths, request)
}

impl ServerHandler for RifftyMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("riffty", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Call `riffty_review_changes` after editing Python, Java, or JS/TS files to auto-heal deterministic bugs and obtain a compact review verdict.",
            )
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        match name {
            REVIEW_TOOL_NAME => Some(Self::review_tool_definition()),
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
}
