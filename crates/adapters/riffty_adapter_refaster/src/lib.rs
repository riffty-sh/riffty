pub mod lexical;
pub mod rule_store;
pub use lexical::strip_comments_and_strings;
pub use rule_store::{
    CompiledDbSummary, InlineFixCase, InlineRuleTests, PackRequires, RuleFacetFilter,
    RuleTestFailure, RuleTestSummary, SqliteQueryResult, WorkspaceManifest,
    compile_yaml_to_sqlite, cpp_rules_from_query, csharp_rules_from_query,
    detect_workspace_dependencies, discover_local_workspace_rule_files, go_rules_from_query,
    load_rules_from_sqlite_for_workspace, query_sqlite_for_workspace,
    query_sqlite_rules_by_facets, rust_rules_from_query, scaffold_rule_yaml, test_yaml_paths,
    zig_rules_from_query,
};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use riffty_adapter_ast_grep::{
    AstGrepCSharpAdapter, AstGrepCppAdapter, AstGrepGoAdapter, AstGrepJavaAdapter,
    AstGrepJsTsAdapter, AstGrepRustAdapter, AstGrepZigAdapter,
};
use riffty_core::{
    AnalysisProvenance, AnalysisTier, AnalysisView, AnalyzePassRequest, AnalyzePassResponse,
    Applicability, CanonicalNode, CanonicalSyntaxTree, CanonicalType, CapturedMetavar, Diagnostic,
    Edit, FileId, Fix, ImportSpec, Language, LanguageAnalyzerPort, LineIndex, NodeId, NodeKind,
    NodeMeta, OverrideRisk, PatternMatch, Purity, RulePlugin, Severity, StoredNode, TextRange,
    TriState, TypeOraclePort, WorkspaceFile,
};
use serde::{Deserialize, Serialize};

static INTERNED_IDS: LazyLock<Mutex<HashSet<&'static str>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

static REGEX_CACHE: LazyLock<Mutex<HashMap<String, Result<regex::Regex, String>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn compile_cached_regex(pattern: &str) -> Result<regex::Regex, String> {
    let mut guard = REGEX_CACHE.lock().expect("regex cache lock");
    if let Some(cached) = guard.get(pattern) {
        return cached.clone();
    }
    let compiled =
        regex::Regex::new(pattern).map_err(|e| format!("invalid guard regex `{pattern}`: {e}"));
    guard.insert(pattern.to_string(), compiled.clone());
    compiled
}

fn intern_rule_id(id: &str) -> &'static str {
    let mut guard = INTERNED_IDS.lock().expect("interner lock");
    if let Some(&existing) = guard.get(id) {
        return existing;
    }
    let leaked: &'static str = Box::leak(id.to_string().into_boxed_str());
    guard.insert(leaked);
    leaked
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PackDefaults {
    #[serde(default)]
    pub language: Option<Language>,
    #[serde(default)]
    pub severity: Option<YamlSeverity>,
    #[serde(default)]
    pub applicability: Option<YamlApplicability>,
    #[serde(default)]
    pub intent: Option<RuleIntent>,
    #[serde(default)]
    pub effect: Option<RuleEffect>,
    #[serde(default)]
    pub confidence: Option<RuleConfidence>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub target_type: Option<String>,
    #[serde(default)]
    pub id_prefix: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CompanionEditSpec {
    pub pattern: String,
    pub replace: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RawRefasterRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub language: Option<Language>,
    #[serde(default)]
    pub severity: Option<YamlSeverity>,
    #[serde(default)]
    pub applicability: Option<YamlApplicability>,
    #[serde(default)]
    pub intent: Option<RuleIntent>,
    #[serde(default)]
    pub effect: Option<RuleEffect>,
    #[serde(default)]
    pub confidence: Option<RuleConfidence>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub message: String,
    pub pattern: String,
    #[serde(default)]
    pub guards: Vec<RefasterGuard>,
    #[serde(default)]
    pub replace: Option<String>,
    #[serde(default)]
    pub companion_edits: Vec<CompanionEditSpec>,
    #[serde(default)]
    pub fix_title: Option<String>,
    #[serde(default)]
    pub imports: Vec<ImportSpec>,
    #[serde(default)]
    pub bind_impure_once: bool,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub finops_impact: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub conflict_group: Option<String>,
    #[serde(default)]
    pub manual_reason: Option<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub reference_url: Option<String>,
    #[serde(default, alias = "lexical_strip")]
    pub strip_comments_and_strings: bool,
    #[serde(default)]
    pub tests: InlineRuleTests,
}

const fn default_priority() -> i32 {
    100
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
#[allow(clippy::large_enum_variant)]
enum YamlDocument {
    Envelope {
        #[serde(default)]
        pack: Option<String>,
        #[serde(default)]
        requires: PackRequires,
        #[serde(default)]
        extends: Vec<String>,
        #[serde(default)]
        defaults: PackDefaults,
        #[serde(default)]
        rename_methods: BTreeMap<String, String>,
        #[serde(default)]
        rename_imports: BTreeMap<String, String>,
        #[serde(default)]
        rules: Vec<RawRefasterRuleSpec>,
    },
    List(Vec<RawRefasterRuleSpec>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleValidationKind {
    DuplicateId,
    DuplicatePattern,
    ConflictingReplacement,
    MissingMetadata,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleValidationIssue {
    pub kind: RuleValidationKind,
    pub rule_id: String,
    pub other_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_source_path: Option<PathBuf>,
    pub detail: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RefasterRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default = "default_language")]
    pub language: Language,
    #[serde(default = "default_severity")]
    pub severity: YamlSeverity,
    #[serde(default = "default_applicability")]
    pub applicability: YamlApplicability,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent: Option<RuleIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<RuleEffect>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<RuleConfidence>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub message: String,
    pub pattern: String,
    #[serde(default)]
    pub guards: Vec<RefasterGuard>,
    #[serde(default)]
    pub replace: Option<String>,
    #[serde(default)]
    pub fix_title: Option<String>,
    #[serde(default)]
    pub imports: Vec<ImportSpec>,
    #[serde(default)]
    pub bind_impure_once: bool,
    #[serde(default)]
    pub cwe: Option<String>,
    #[serde(default)]
    pub finops_impact: Option<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
    #[serde(default)]
    pub conflict_group: Option<String>,
    #[serde(default)]
    pub manual_reason: Option<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub reference_url: Option<String>,
    #[serde(default, alias = "lexical_strip")]
    pub strip_comments_and_strings: bool,
    #[serde(default)]
    pub companion_edits: Vec<CompanionEditSpec>,
    #[serde(default)]
    pub tests: InlineRuleTests,
}

const fn default_language() -> Language {
    Language::Python
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlSeverity {
    #[serde(alias = "Error", alias = "ERROR")]
    Error,
    #[serde(alias = "Warning", alias = "WARNING")]
    Warning,
    #[serde(alias = "Info", alias = "INFO")]
    Info,
}

const fn default_severity() -> YamlSeverity {
    YamlSeverity::Warning
}

impl From<YamlSeverity> for Severity {
    fn from(value: YamlSeverity) -> Self {
        match value {
            YamlSeverity::Error => Severity::Error,
            YamlSeverity::Warning => Severity::Warning,
            YamlSeverity::Info => Severity::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlApplicability {
    #[serde(alias = "Safe", alias = "SAFE")]
    Safe,
    #[serde(alias = "Unsafe", alias = "UNSAFE")]
    Unsafe,
    #[serde(alias = "ManualOnly", alias = "MANUAL_ONLY")]
    ManualOnly,
}

const fn default_applicability() -> YamlApplicability {
    YamlApplicability::Safe
}

impl From<YamlApplicability> for Applicability {
    fn from(value: YamlApplicability) -> Self {
        match value {
            YamlApplicability::Safe => Applicability::Safe,
            YamlApplicability::Unsafe => Applicability::Unsafe,
            YamlApplicability::ManualOnly => Applicability::ManualOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleIntent {
    Bug,
    Security,
    Performance,
    Migration,
    Reliability,
    Architecture,
    Style,
}

impl RuleIntent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Security => "security",
            Self::Performance => "performance",
            Self::Migration => "migration",
            Self::Reliability => "reliability",
            Self::Architecture => "architecture",
            Self::Style => "style",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEffect {
    Memory,
    Cpu,
    EventLoop,
    ResourceLeak,
    Authz,
    Injection,
    DataLoss,
    BundleSize,
    Compatibility,
    Correctness,
    Maintainability,
}

impl RuleEffect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Cpu => "cpu",
            Self::EventLoop => "event_loop",
            Self::ResourceLeak => "resource_leak",
            Self::Authz => "authz",
            Self::Injection => "injection",
            Self::DataLoss => "data_loss",
            Self::BundleSize => "bundle_size",
            Self::Compatibility => "compatibility",
            Self::Correctness => "correctness",
            Self::Maintainability => "maintainability",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleConfidence {
    High,
    Medium,
    Low,
}

impl RuleConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

fn merge_normalized_tags(default_tags: &[String], rule_tags: &[String]) -> Vec<String> {
    let mut merged = Vec::new();
    let mut seen = HashSet::new();
    for tag in default_tags.iter().chain(rule_tags.iter()) {
        let norm = tag.trim().to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            merged.push(norm);
        }
    }
    merged
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum YamlPurity {
    #[serde(alias = "Pure", alias = "PURE")]
    Pure,
    #[serde(alias = "ReadOnly", alias = "READ_ONLY")]
    ReadOnly,
    #[serde(alias = "SideEffecting", alias = "SIDE_EFFECTING")]
    SideEffecting,
}

const fn default_purity() -> YamlPurity {
    YamlPurity::Pure
}

const fn default_true() -> bool {
    true
}

impl From<YamlPurity> for Purity {
    fn from(value: YamlPurity) -> Self {
        match value {
            YamlPurity::Pure => Purity::Pure,
            YamlPurity::ReadOnly => Purity::ReadOnly,
            YamlPurity::SideEffecting => Purity::SideEffecting,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RefasterGuard {
    FqnameIn {
        #[serde(default)]
        target: Option<String>,
        allowed: Vec<String>,
    },
    TypeAssignableTo {
        target: String,
        expected_type: String,
    },
    Purity {
        target: String,
        #[serde(default = "default_purity")]
        expected: YamlPurity,
    },
    CallableAcceptsKwarg {
        target: String,
        kwarg: String,
        #[serde(default = "default_true")]
        expected: bool,
    },
    #[serde(alias = "enclosing_async_fn")]
    InsideAsyncDef {
        #[serde(default = "default_true")]
        expected: bool,
    },
    InsideSubclassOf {
        expected_type: String,
    },
    NotOverriddenBelow {
        target: String,
        method: String,
        base_type: String,
        #[serde(default)]
        downgrade_to_unsafe: bool,
    },
    NotInsideWith {
        callees: Vec<String>,
    },
    MetavarRegex {
        #[serde(default)]
        target: Option<String>,
        regex: String,
    },
    MetavarNotRegex {
        #[serde(default)]
        target: Option<String>,
        regex: String,
    },
    FileContainsRegex {
        regex: String,
        #[serde(default, alias = "lexical_strip")]
        strip_comments_and_strings: bool,
    },
    FileNotContainsRegex {
        regex: String,
        #[serde(default, alias = "lexical_strip")]
        strip_comments_and_strings: bool,
    },
}

/// Evaluates a declarative Refaster YAML rule by bridging `PatternMatcherPort` (`ast-grep`)
/// byte spans to `TypeOraclePort` semantic/purity guards (`R05`).
pub struct RefasterYamlRule {
    static_id: &'static str,
    spec: RefasterRuleSpec,
}

impl RefasterYamlRule {
    pub fn new(spec: RefasterRuleSpec) -> Self {
        let static_id = intern_rule_id(&spec.id);
        Self { static_id, spec }
    }

    pub fn language(&self) -> Language {
        self.spec.language
    }

    pub fn spec(&self) -> &RefasterRuleSpec {
        &self.spec
    }

    pub fn load_specs_from_str(yaml: &str) -> Result<Vec<RefasterRuleSpec>, String> {
        let (specs, extends) = Self::parse_document(yaml)?;
        if !extends.is_empty() {
            return Err(
                "Refaster YAML `extends` requires loading from a file path via `load_specs_from_file`"
                    .to_string(),
            );
        }
        Ok(specs)
    }

    fn parse_document(yaml: &str) -> Result<(Vec<RefasterRuleSpec>, Vec<String>), String> {
        let parsed: YamlDocument =
            serde_yaml_ng::from_str(yaml).map_err(|e| format!("invalid Refaster YAML: {e}"))?;
        let (pack, extends, defaults, rename_methods, rename_imports, raw_rules) = match parsed {
            YamlDocument::Envelope {
                pack,
                requires: _,
                extends,
                defaults,
                rename_methods,
                rename_imports,
                rules,
            } => (
                pack,
                extends,
                defaults,
                rename_methods,
                rename_imports,
                rules,
            ),
            YamlDocument::List(rules) => (
                None,
                Vec::new(),
                PackDefaults::default(),
                BTreeMap::new(),
                BTreeMap::new(),
                rules,
            ),
        };

        let default_lang = defaults.language.unwrap_or_else(default_language);
        let default_sev = defaults.severity.unwrap_or_else(default_severity);
        let default_app = defaults.applicability.unwrap_or_else(default_applicability);
        let prefix = defaults
            .id_prefix
            .as_deref()
            .or(pack.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut specs: Vec<RefasterRuleSpec> = Vec::new();

        // 1. Desugar OpenRewrite-style `rename_methods` table into `RefasterRuleSpec`
        for (old_method, new_method) in rename_methods {
            let old_m = old_method.trim();
            let new_m = new_method.trim();
            if old_m.is_empty() || new_m.is_empty() {
                return Err(
                    "Refaster `rename_methods` entries must have non-empty old and new method names"
                        .to_string(),
                );
            }
            let slug = format!("{}-to-{}", old_m.replace('_', "-"), new_m.replace('_', "-"));
            let id = match prefix {
                Some(p) => format!("{p}/{slug}"),
                None => format!("RFT-RENAME-METHOD-{slug}"),
            };
            let mut guards = Vec::new();
            let target_desc = if let Some(ref ty) = defaults.target_type {
                guards.push(RefasterGuard::TypeAssignableTo {
                    target: "$TARGET".to_string(),
                    expected_type: ty.clone(),
                });
                format!(" on `{ty}`")
            } else {
                String::new()
            };
            let method_tags = if defaults.tags.is_empty() {
                vec!["migration".to_string(), "rename-method".to_string()]
            } else {
                merge_normalized_tags(&defaults.tags, &[])
            };
            specs.push(RefasterRuleSpec {
                id,
                name: format!("rename-method-{slug}"),
                language: default_lang,
                severity: default_sev,
                applicability: default_app,
                intent: defaults.intent.or(Some(RuleIntent::Migration)),
                effect: defaults.effect.or(Some(RuleEffect::Compatibility)),
                confidence: defaults.confidence.or(Some(RuleConfidence::High)),
                tags: method_tags,
                message: format!("Deprecated method `.{old_m}()`{target_desc}; use `.{new_m}()`."),
                pattern: format!("$TARGET.{old_m}($$$ARGS)"),
                guards,
                replace: Some(format!("$TARGET.{new_m}($$$ARGS)")),
                fix_title: Some(format!("Migrate `.{old_m}(...)` to `.{new_m}(...)`")),
                imports: Vec::new(),
                bind_impure_once: false,
                cwe: None,
                finops_impact: None,
                priority: default_priority(),
                conflict_group: None,
                manual_reason: None,
                checklist: Vec::new(),
                reference_url: None,
                strip_comments_and_strings: false,
                companion_edits: Vec::new(),
                tests: InlineRuleTests::default(),
            });
        }

        // 2. Desugar `rename_imports` table into `RefasterRuleSpec`
        for (old_mod, new_mod) in rename_imports {
            let old_m = old_mod.trim();
            let new_m = new_mod.trim();
            if old_m.is_empty() || new_m.is_empty() {
                return Err(
                    "Refaster `rename_imports` entries must have non-empty old and new import targets"
                        .to_string(),
                );
            }
            let slug = format!(
                "{}-to-{}",
                old_m.replace(['.', '/', '@', '_'], "-"),
                new_m.replace(['.', '/', '@', '_'], "-")
            );
            let id = match prefix {
                Some(p) => format!("{p}/import-{slug}"),
                None => format!("RFT-RENAME-IMPORT-{slug}"),
            };
            let (pattern, replace) = match default_lang {
                Language::Python => (format!("import {old_m}"), format!("import {new_m}")),
                Language::Java => (format!("import {old_m};"), format!("import {new_m};")),
                Language::JsTs => (
                    format!("import $$$BINDINGS from '{old_m}'"),
                    format!("import $$$BINDINGS from '{new_m}'"),
                ),
                Language::Rust => (format!("use {old_m};"), format!("use {new_m};")),
                Language::Go => (format!("\"{old_m}\""), format!("\"{new_m}\"")),
                Language::CSharp => (format!("using {old_m};"), format!("using {new_m};")),
                Language::Zig => (
                    format!("@import(\"{old_m}\")"),
                    format!("@import(\"{new_m}\")"),
                ),
                Language::Cpp => (
                    format!("#include <{old_m}>"),
                    format!("#include <{new_m}>"),
                ),
            };
            let import_tags = if defaults.tags.is_empty() {
                vec!["migration".to_string(), "rename-import".to_string()]
            } else {
                merge_normalized_tags(&defaults.tags, &[])
            };
            specs.push(RefasterRuleSpec {
                id,
                name: format!("rename-import-{slug}"),
                language: default_lang,
                severity: default_sev,
                applicability: default_app,
                intent: defaults.intent.or(Some(RuleIntent::Migration)),
                effect: defaults.effect.or(Some(RuleEffect::Compatibility)),
                confidence: defaults.confidence.or(Some(RuleConfidence::High)),
                tags: import_tags,
                message: format!("Deprecated import `{old_m}`; migrate to `{new_m}`."),
                pattern,
                guards: Vec::new(),
                replace: Some(replace),
                fix_title: Some(format!("Migrate import `{old_m}` to `{new_m}`")),
                imports: Vec::new(),
                bind_impure_once: false,
                cwe: None,
                finops_impact: None,
                priority: default_priority(),
                conflict_group: None,
                manual_reason: None,
                checklist: Vec::new(),
                reference_url: None,
                strip_comments_and_strings: false,
                companion_edits: Vec::new(),
                tests: InlineRuleTests::default(),
            });
        }

        // 3. Materialize explicit `rules` applying pack-level `defaults`
        for raw in raw_rules {
            let tags = merge_normalized_tags(&defaults.tags, &raw.tags);
            specs.push(RefasterRuleSpec {
                id: raw.id,
                name: raw.name,
                language: raw.language.unwrap_or(default_lang),
                severity: raw.severity.unwrap_or(default_sev),
                applicability: raw.applicability.unwrap_or(default_app),
                intent: raw.intent.or(defaults.intent),
                effect: raw.effect.or(defaults.effect),
                confidence: raw.confidence.or(defaults.confidence),
                tags,
                message: raw.message,
                pattern: raw.pattern,
                guards: raw.guards,
                replace: raw.replace,
                fix_title: raw.fix_title,
                imports: raw.imports,
                bind_impure_once: raw.bind_impure_once,
                cwe: raw.cwe,
                finops_impact: raw.finops_impact,
                priority: raw.priority,
                conflict_group: raw.conflict_group,
                manual_reason: raw.manual_reason,
                checklist: raw.checklist,
                reference_url: raw.reference_url,
                strip_comments_and_strings: raw.strip_comments_and_strings,
                companion_edits: raw.companion_edits,
                tests: raw.tests,
            });
        }

        for spec in &specs {
            if spec.id.trim().is_empty() {
                return Err("Refaster rule `id` must not be empty".to_string());
            }
            if spec.pattern.trim().is_empty() {
                return Err(format!(
                    "Refaster rule `{}` has an empty `pattern`",
                    spec.id
                ));
            }
        }
        Ok((specs, extends))
    }

    fn load_specs_from_file_recursive(
        path: &Path,
        visiting: &mut HashSet<PathBuf>,
    ) -> Result<Vec<RefasterRuleSpec>, String> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if !visiting.insert(canonical.clone()) {
            return Err(format!(
                "cyclic Refaster YAML `extends` detected at `{}`",
                path.display()
            ));
        }

        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read Refaster YAML `{}`: {e}", path.display()))?;
        let (local_specs, extends) = Self::parse_document(&content)?;

        let parent_dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut combined = Vec::new();
        for ext_rel in extends {
            let ext_path = if Path::new(&ext_rel).is_absolute() {
                PathBuf::from(&ext_rel)
            } else {
                parent_dir.join(&ext_rel)
            };
            let ext_specs = Self::load_specs_from_file_recursive(&ext_path, visiting)?;
            combined.extend(ext_specs);
        }
        combined.extend(local_specs);
        visiting.remove(&canonical);
        Ok(combined)
    }

    pub fn load_specs_from_file(path: &Path) -> Result<Vec<RefasterRuleSpec>, String> {
        let mut visiting = HashSet::new();
        Self::load_specs_from_file_recursive(path, &mut visiting)
    }

    pub fn from_yaml_str(yaml: &str) -> Result<Vec<Box<dyn RulePlugin>>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .map(|spec| Box::new(Self::new(spec)) as Box<dyn RulePlugin>)
            .collect())
    }

    pub fn from_yaml_str_for_language(
        yaml: &str,
        language: Language,
    ) -> Result<Vec<Box<dyn RulePlugin>>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == language)
            .map(|spec| Box::new(Self::new(spec)) as Box<dyn RulePlugin>)
            .collect())
    }

    pub fn from_yaml_file(path: &Path) -> Result<Vec<Box<dyn RulePlugin>>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .map(|spec| Box::new(Self::new(spec)) as Box<dyn RulePlugin>)
            .collect())
    }

    pub fn from_yaml_file_for_language(
        path: &Path,
        language: Language,
    ) -> Result<Vec<Box<dyn RulePlugin>>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == language)
            .map(|spec| Box::new(Self::new(spec)) as Box<dyn RulePlugin>)
            .collect())
    }

    pub fn jsts_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::JsTs)
            .map(Self::new)
            .collect())
    }

    pub fn jsts_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::JsTs)
            .map(Self::new)
            .collect())
    }

    pub fn java_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Java)
            .map(Self::new)
            .collect())
    }

    pub fn java_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Java)
            .map(Self::new)
            .collect())
    }

    pub fn rust_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Rust)
            .map(Self::new)
            .collect())
    }

    pub fn rust_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Rust)
            .map(Self::new)
            .collect())
    }

    pub fn go_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Go)
            .map(Self::new)
            .collect())
    }

    pub fn csharp_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::CSharp)
            .map(Self::new)
            .collect())
    }

    pub fn go_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Go)
            .map(Self::new)
            .collect())
    }

    pub fn csharp_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::CSharp)
            .map(Self::new)
            .collect())
    }

    pub fn zig_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Zig)
            .map(Self::new)
            .collect())
    }

    pub fn cpp_rules_from_file(path: &Path) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_file(path)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Cpp)
            .map(Self::new)
            .collect())
    }

    pub fn zig_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Zig)
            .map(Self::new)
            .collect())
    }

    pub fn cpp_rules_from_str(yaml: &str) -> Result<Vec<Self>, String> {
        let specs = Self::load_specs_from_str(yaml)?;
        Ok(specs
            .into_iter()
            .filter(|spec| spec.language == Language::Cpp)
            .map(Self::new)
            .collect())
    }
}

fn normalize_pattern_signature(pattern: &str) -> String {
    pattern.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn guards_signature(guards: &[RefasterGuard]) -> String {
    serde_json::to_string(guards).unwrap_or_default()
}

/// Validates a collection of Refaster rule specs for duplicate IDs, duplicate
/// `(language, normalized_pattern, guards)` signatures, and conflicting replacements.
pub fn validate_rule_specs(specs: &[RefasterRuleSpec]) -> Vec<RuleValidationIssue> {
    let with_sources: Vec<(Option<PathBuf>, RefasterRuleSpec)> =
        specs.iter().cloned().map(|spec| (None, spec)).collect();
    validate_rule_specs_with_sources(&with_sources)
}

/// Validates Refaster rule specs paired with their optional source YAML file paths,
/// recording both conflicting source paths on every `RuleValidationIssue`.
pub fn validate_rule_specs_with_sources(
    specs: &[(Option<PathBuf>, RefasterRuleSpec)],
) -> Vec<RuleValidationIssue> {
    validate_rule_specs_with_sources_opts(specs, false)
}

/// Validates Refaster rule specs with optional strict enforcement of facet metadata
/// (`intent`, `effect`, `confidence`, and non-empty `tags`).
pub fn validate_rule_specs_with_sources_opts(
    specs: &[(Option<PathBuf>, RefasterRuleSpec)],
    require_facets: bool,
) -> Vec<RuleValidationIssue> {
    type RuleSigKey = (Language, String, String);
    type RuleSigEntry = (String, Option<String>, Option<PathBuf>);

    let mut issues = Vec::new();
    let mut seen_ids: HashMap<String, (usize, Option<PathBuf>)> = HashMap::new();
    let mut seen_sigs: HashMap<RuleSigKey, RuleSigEntry> = HashMap::new();

    for (idx, (src, spec)) in specs.iter().enumerate() {
        if require_facets {
            let mut missing = Vec::new();
            if spec.intent.is_none() {
                missing.push("intent");
            }
            if spec.effect.is_none() {
                missing.push("effect");
            }
            if spec.confidence.is_none() {
                missing.push("confidence");
            }
            if spec.tags.is_empty() {
                missing.push("tags");
            }
            if !missing.is_empty() {
                let detail = match src {
                    Some(p) => format!(
                        "Rule `{}` in `{}` is missing required facet attribute(s): {}",
                        spec.id,
                        p.display(),
                        missing.join(", ")
                    ),
                    None => format!(
                        "Rule `{}` is missing required facet attribute(s): {}",
                        spec.id,
                        missing.join(", ")
                    ),
                };
                issues.push(RuleValidationIssue {
                    kind: RuleValidationKind::MissingMetadata,
                    rule_id: spec.id.clone(),
                    other_rule_id: None,
                    source_path: src.clone(),
                    other_source_path: None,
                    detail,
                });
            }
        }
        if let Some((first_idx, first_src)) = seen_ids.get(&spec.id) {
            let detail = match (first_src, src) {
                (Some(first_p), Some(cur_p)) => format!(
                    "Duplicate rule id `{}` (first seen in `{}` at index {first_idx}, repeated in `{}` at {idx})",
                    spec.id,
                    first_p.display(),
                    cur_p.display()
                ),
                _ => format!(
                    "Duplicate rule id `{}` (first seen at index {first_idx}, repeated at {idx})",
                    spec.id
                ),
            };
            issues.push(RuleValidationIssue {
                kind: RuleValidationKind::DuplicateId,
                rule_id: spec.id.clone(),
                other_rule_id: Some(specs[*first_idx].1.id.clone()),
                source_path: src.clone(),
                other_source_path: first_src.clone(),
                detail,
            });
        } else {
            seen_ids.insert(spec.id.clone(), (idx, src.clone()));
        }

        let sig = (
            spec.language,
            normalize_pattern_signature(&spec.pattern),
            guards_signature(&spec.guards),
        );
        let norm_replace = spec.replace.as_deref().map(normalize_pattern_signature);
        if let Some((first_id, first_replace, first_src)) = seen_sigs.get(&sig) {
            if first_id != &spec.id {
                if first_replace != &norm_replace {
                    let detail = match (src, first_src) {
                        (Some(cur_p), Some(first_p)) => format!(
                            "Rule `{}` in `{}` conflicts with `{}` in `{}` on identical ({}, pattern, guards) with different replacements",
                            spec.id,
                            cur_p.display(),
                            first_id,
                            first_p.display(),
                            spec.language.as_str()
                        ),
                        _ => format!(
                            "Rule `{}` conflicts with `{}` on identical ({}, pattern, guards) with different replacements",
                            spec.id,
                            first_id,
                            spec.language.as_str()
                        ),
                    };
                    issues.push(RuleValidationIssue {
                        kind: RuleValidationKind::ConflictingReplacement,
                        rule_id: spec.id.clone(),
                        other_rule_id: Some(first_id.clone()),
                        source_path: src.clone(),
                        other_source_path: first_src.clone(),
                        detail,
                    });
                } else {
                    let detail = match (src, first_src) {
                        (Some(cur_p), Some(first_p)) => format!(
                            "Rule `{}` in `{}` duplicates `{}` in `{}` with identical ({}, pattern, guards)",
                            spec.id,
                            cur_p.display(),
                            first_id,
                            first_p.display(),
                            spec.language.as_str()
                        ),
                        _ => format!(
                            "Rule `{}` duplicates `{}` with identical ({}, pattern, guards)",
                            spec.id,
                            first_id,
                            spec.language.as_str()
                        ),
                    };
                    issues.push(RuleValidationIssue {
                        kind: RuleValidationKind::DuplicatePattern,
                        rule_id: spec.id.clone(),
                        other_rule_id: Some(first_id.clone()),
                        source_path: src.clone(),
                        other_source_path: first_src.clone(),
                        detail,
                    });
                }
            }
        } else {
            seen_sigs.insert(sig, (spec.id.clone(), norm_replace, src.clone()));
        }
    }

    issues
}

/// Loads all `.yml`/`.yaml` files from the provided file/directory paths and validates them.
pub fn validate_yaml_paths(paths: &[PathBuf]) -> Result<(usize, Vec<RuleValidationIssue>), String> {
    validate_yaml_paths_strict(paths, false)
}

pub fn validate_yaml_paths_strict(
    paths: &[PathBuf],
    require_facets: bool,
) -> Result<(usize, Vec<RuleValidationIssue>), String> {
    let mut yaml_files: Vec<PathBuf> = Vec::new();
    for p in paths {
        collect_yaml_files(p, &mut yaml_files)?;
    }
    yaml_files.sort();
    let mut all_specs = Vec::new();
    for file in &yaml_files {
        let specs = RefasterYamlRule::load_specs_from_file(file)?;
        for spec in specs {
            all_specs.push((Some(file.clone()), spec));
        }
    }
    let issues = validate_rule_specs_with_sources_opts(&all_specs, require_facets);
    Ok((all_specs.len(), issues))
}

fn collect_yaml_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    if path.is_dir() {
        let entries = std::fs::read_dir(path)
            .map_err(|e| format!("failed to read directory `{}`: {e}", path.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("failed to read entry: {e}"))?;
            let p = entry.path();
            if p.is_dir() {
                collect_yaml_files(&p, out)?;
            } else if p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml")
            }) {
                out.push(p);
            }
        }
        return Ok(());
    }
    Err(format!("path does not exist: `{}`", path.display()))
}

/// Evaluates `language: java` Refaster YAML rules against a single Java source file
/// using `AstGrepJavaAdapter` (`tree-sitter-java`).
pub fn evaluate_java_refaster_rules(
    file_id: FileId,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let matcher = AstGrepJavaAdapter;
    let oracle = NoOpTypeOracle;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::Java {
            continue;
        }
        for d in rule.evaluate(&root_node, &view) {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            if is_jsts_line_suppressed(line_text, &d.rule_id) {
                continue;
            }
            out.push(d);
        }
    }
    out
}

/// `LanguageAnalyzerPort` executing custom `language: java` Refaster YAML rule packs.
pub struct JavaRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for JavaRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::Java
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["java"]
    }

    fn max_fixpoint_passes(&self) -> usize {
        3
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_java_refaster_rules(
                wf.file_id,
                &wf.relative_path,
                &wf.source,
                &self.rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }
        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Java,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-java refaster ({} custom YAML rule(s))",
                    self.rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

/// Evaluates `language: rust` Refaster YAML rules against a single Rust source file
/// using `AstGrepRustAdapter` (`tree-sitter-rust`).
pub fn evaluate_rust_refaster_rules(
    file_id: FileId,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let oracle = NoOpTypeOracle;
    let matcher = AstGrepRustAdapter;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::Rust {
            continue;
        }
        for d in rule.evaluate(&root_node, &view) {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            let prev_suppressed = if line > 1 {
                is_jsts_line_suppressed(line_index.line_slice(source, line - 1), &d.rule_id)
            } else {
                false
            };
            if is_jsts_line_suppressed(line_text, &d.rule_id) || prev_suppressed {
                continue;
            }
            out.push(d);
        }
    }
    out
}

/// `LanguageAnalyzerPort` executing custom `language: rust` Refaster YAML rule packs.
pub struct RustRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for RustRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::Rust
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["rs"]
    }

    fn max_fixpoint_passes(&self) -> usize {
        3
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_rust_refaster_rules(
                wf.file_id,
                &wf.relative_path,
                &wf.source,
                &self.rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }
        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Rust,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-rust refaster ({} custom YAML rule(s))",
                    self.rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

/// Evaluates `language: go` Refaster YAML rules against a single Go source file
/// using `AstGrepGoAdapter` (`tree-sitter-go`).
pub fn evaluate_go_refaster_rules(
    file_id: FileId,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let oracle = NoOpTypeOracle;
    let matcher = AstGrepGoAdapter;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::Go {
            continue;
        }
        for d in rule.evaluate(&root_node, &view) {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            let prev_suppressed = if line > 1 {
                is_jsts_line_suppressed(line_index.line_slice(source, line - 1), &d.rule_id)
            } else {
                false
            };
            if is_jsts_line_suppressed(line_text, &d.rule_id) || prev_suppressed {
                continue;
            }
            out.push(d);
        }
    }
    out
}

/// Evaluates `language: csharp` Refaster YAML rules against a single C# source file
/// using `AstGrepCSharpAdapter` (`tree-sitter-c-sharp`).
pub fn evaluate_csharp_refaster_rules(
    file_id: FileId,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let oracle = NoOpTypeOracle;
    let matcher = AstGrepCSharpAdapter;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::CSharp {
            continue;
        }
        for d in rule.evaluate(&root_node, &view) {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            let prev_suppressed = if line > 1 {
                is_jsts_line_suppressed(line_index.line_slice(source, line - 1), &d.rule_id)
            } else {
                false
            };
            if is_jsts_line_suppressed(line_text, &d.rule_id) || prev_suppressed {
                continue;
            }
            out.push(d);
        }
    }
    out
}

/// Evaluates all `language: cpp` Refaster YAML rules against a single C++ source file,
/// honoring `// riffty:ignore` inline and previous-line suppressions.
pub fn evaluate_cpp_refaster_rules(
    file_id: FileId,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let oracle = NoOpTypeOracle;
    let matcher = AstGrepCppAdapter;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::Cpp {
            continue;
        }
        for d in rule.evaluate(&root_node, &view) {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            let prev_suppressed = if line > 1 {
                is_jsts_line_suppressed(line_index.line_slice(source, line - 1), &d.rule_id)
            } else {
                false
            };
            if is_jsts_line_suppressed(line_text, &d.rule_id) || prev_suppressed {
                continue;
            }
            out.push(d);
        }
    }
    out
}

/// `LanguageAnalyzerPort` executing custom `language: go` Refaster YAML rule packs.
pub struct GoRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for GoRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::Go
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["go"]
    }

    fn max_fixpoint_passes(&self) -> usize {
        3
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_go_refaster_rules(
                wf.file_id,
                &wf.relative_path,
                &wf.source,
                &self.rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }
        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Go,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-go refaster ({} custom YAML rule(s))",
                    self.rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

/// `LanguageAnalyzerPort` executing custom `language: csharp` Refaster YAML rule packs.
pub struct CSharpRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for CSharpRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::CSharp
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cs"]
    }

    fn max_fixpoint_passes(&self) -> usize {
        3
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_csharp_refaster_rules(
                wf.file_id,
                &wf.relative_path,
                &wf.source,
                &self.rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }
        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::CSharp,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-c-sharp refaster ({} custom YAML rule(s))",
                    self.rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

/// Evaluates `language: zig` Refaster YAML rules against a single Zig source file
/// using `AstGrepZigAdapter` (`tree-sitter-zig`).
pub fn evaluate_zig_refaster_rules(
    file_id: FileId,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let oracle = NoOpTypeOracle;
    let matcher = AstGrepZigAdapter;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::Zig {
            continue;
        }
        for d in rule.evaluate(&root_node, &view) {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            let prev_suppressed = if line > 1 {
                is_jsts_line_suppressed(line_index.line_slice(source, line - 1), &d.rule_id)
            } else {
                false
            };
            if is_jsts_line_suppressed(line_text, &d.rule_id) || prev_suppressed {
                continue;
            }
            out.push(d);
        }
    }
    out
}

/// `LanguageAnalyzerPort` executing custom `language: zig` Refaster YAML rule packs.
pub struct ZigRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for ZigRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::Zig
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["zig", "zon"]
    }

    fn max_fixpoint_passes(&self) -> usize {
        3
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_zig_refaster_rules(
                wf.file_id,
                &wf.relative_path,
                &wf.source,
                &self.rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }
        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Zig,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-zig refaster ({} custom YAML rule(s))",
                    self.rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

/// `LanguageAnalyzerPort` executing custom `language: cpp` Refaster YAML rule packs.
pub struct CppRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for CppRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::Cpp
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["cpp", "cc", "cxx", "hpp", "hh", "hxx"]
    }

    fn max_fixpoint_passes(&self) -> usize {
        3
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_cpp_refaster_rules(
                wf.file_id,
                &wf.relative_path,
                &wf.source,
                &self.rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }
        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Cpp,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-cpp refaster ({} custom YAML rule(s))",
                    self.rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

struct NoOpTypeOracle;

impl TypeOraclePort for NoOpTypeOracle {
    fn index_workspace(&self, _files: &[WorkspaceFile]) {}
    fn type_of(&self, _file: FileId, _range: TextRange) -> CanonicalType {
        CanonicalType::Unknown
    }
    fn resolve_fqname(&self, _file: FileId, _range: TextRange) -> Option<String> {
        None
    }
    fn can_be_none(&self, _file: FileId, _range: TextRange) -> TriState {
        TriState::Unknown
    }
    fn expression_purity(&self, _file: FileId, _range: TextRange) -> Purity {
        Purity::SideEffecting
    }
    fn is_subtype(&self, _sub: &CanonicalType, _sup: &CanonicalType) -> TriState {
        TriState::Unknown
    }
    fn reverse_dependents(
        &self,
        _file: FileId,
        _changed: &[TextRange],
    ) -> Vec<(FileId, TextRange)> {
        Vec::new()
    }
}

/// Evaluates `language: jsts` Refaster YAML rules against a single JS/TS source file using
/// `AstGrepJsTsAdapter` (`TypeScript` / `Tsx` / `JavaScript` grammar inferred from extension).
pub fn evaluate_jsts_refaster_rules(
    file_id: FileId,
    file_path: &Path,
    relative_path: &str,
    source: &str,
    rules: &[RefasterYamlRule],
) -> Vec<Diagnostic> {
    if rules.is_empty() {
        return Vec::new();
    }
    let matcher = AstGrepJsTsAdapter::for_path(file_path);
    let oracle = NoOpTypeOracle;
    let stored_root = StoredNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        children: Vec::new(),
        meta: NodeMeta::None,
    };
    let root_node = CanonicalNode {
        id: NodeId(0),
        kind: NodeKind::Module,
        range: TextRange::new(0, source.len() as u32),
        parent: None,
        raw_text: source,
    };
    let tree = CanonicalSyntaxTree::new(file_id, source.to_string(), vec![stored_root], Vec::new());
    let view = AnalysisView {
        file_id,
        file_path: relative_path,
        tree: &tree,
        oracle: &oracle,
        pattern_matcher: Some(&matcher),
    };
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    for rule in rules {
        if rule.language() != Language::JsTs {
            continue;
        }
        let diags = rule.evaluate(&root_node, &view);
        for d in diags {
            let line = line_index.line_of(d.range.start);
            let line_text = line_index.line_slice(source, line);
            if is_jsts_line_suppressed(line_text, &d.rule_id) {
                continue;
            }
            if line > 1 {
                let prev_text = line_index.line_slice(source, line - 1);
                if prev_text.trim_start().starts_with("//")
                    && is_jsts_line_suppressed(prev_text, &d.rule_id)
                {
                    continue;
                }
            }
            out.push(d);
        }
    }
    out
}

fn is_jsts_line_suppressed(line_text: &str, rule_id: &str) -> bool {
    let Some(comment_idx) = line_text.find("//") else {
        return false;
    };
    let comment = line_text[comment_idx + 2..].trim();
    let Some(rest) = comment.strip_prefix("riffty:") else {
        return false;
    };
    let rest = rest.trim();
    if let Some(after_ignore) = rest.strip_prefix("ignore") {
        let after_ignore = after_ignore.trim();
        if let Some(inner) = after_ignore.strip_prefix('[')
            && let Some(end) = inner.find(']')
        {
            return inner[..end]
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case(rule_id) || tok.trim() == "*");
        }
        if after_ignore.is_empty() || after_ignore.starts_with("--") {
            return true;
        }
    }
    false
}

/// Minimal Tier 1 JS/TS analyzer for Milestone 0 that evaluates `language: jsts` Refaster YAML rules.
#[derive(Default)]
pub struct JsTsRefasterAnalyzer {
    pub rules: Vec<RefasterYamlRule>,
}

impl LanguageAnalyzerPort for JsTsRefasterAnalyzer {
    fn language(&self) -> Language {
        Language::JsTs
    }

    fn extensions(&self) -> &'static [&'static str] {
        Language::JSTS_EXTENSIONS
    }

    fn analyze_pass(&self, req: &AnalyzePassRequest<'_>) -> Result<AnalyzePassResponse, String> {
        let mut loaded_rules: Vec<RefasterYamlRule> = Vec::new();
        for rp in req.rules_paths {
            loaded_rules.extend(RefasterYamlRule::jsts_rules_from_file(rp)?);
        }
        let active_rules: &[RefasterYamlRule] = if self.rules.is_empty() {
            &loaded_rules
        } else {
            &self.rules
        };

        let mut diagnostics = Vec::new();
        let mut files_analyzed = 0usize;
        for wf in req.files {
            if let Some(scopes) = req.scoped_ranges
                && !scopes.contains_key(&wf.file_id)
            {
                continue;
            }
            files_analyzed += 1;
            let mut diags = evaluate_jsts_refaster_rules(
                wf.file_id,
                &wf.path,
                &wf.relative_path,
                &wf.source,
                active_rules,
            );
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(diags);
        }

        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::JsTs,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some("ast-grep (jsts refaster)".to_string()),
                degraded_reason: Some(
                    "Tier 2 JS/TS semantic checker not active; syntactic Refaster rules only"
                        .to_string(),
                ),
                remediation_hint: Some(
                    "Install node_modules (`npm ci --ignore-scripts`) and enable Tier 2 tsrs"
                        .to_string(),
                ),
            },
        })
    }
}

impl RulePlugin for RefasterYamlRule {
    fn id(&self) -> &'static str {
        self.static_id
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const MODULE_ONLY: &[NodeKind] = &[NodeKind::Module];
        MODULE_ONLY
    }

    fn evaluate(&self, _node: &CanonicalNode, view: &AnalysisView) -> Vec<Diagnostic> {
        let Some(matcher) = view.pattern_matcher else {
            return Vec::new();
        };
        let Ok(matches) = matcher.find_matches(&view.tree.source, &self.spec.pattern) else {
            return Vec::new();
        };

        let needs_strip = self.spec.guards.iter().any(|g| match g {
            RefasterGuard::FileContainsRegex {
                strip_comments_and_strings,
                ..
            }
            | RefasterGuard::FileNotContainsRegex {
                strip_comments_and_strings,
                ..
            } => *strip_comments_and_strings || self.spec.strip_comments_and_strings,
            _ => false,
        });
        let stripped_source =
            needs_strip.then(|| strip_comments_and_strings(&view.tree.source, self.spec.language));

        let mut diagnostics = Vec::new();
        for m in matches {
            let Some((type_proof, force_unsafe)) = evaluate_guards(
                &self.spec.guards,
                self.spec.strip_comments_and_strings,
                stripped_source.as_deref(),
                &m,
                view,
            ) else {
                continue;
            };

            let base_message =
                interpolate_template(&self.spec.message, &m.captures, &view.tree.source);
            let message = format_audit_card_message(&self.spec, &base_message);
            let mut fix = self
                .spec
                .replace
                .as_deref()
                .and_then(|tpl| build_purity_guarded_fix(&self.spec, tpl, &m, view));
            if force_unsafe
                && let Some(ref mut f) = fix
                && f.applicability == Applicability::Safe
            {
                f.applicability = Applicability::Unsafe;
            }

            diagnostics.push(Diagnostic {
                rule_id: self.spec.id.clone(),
                rule_name: self.spec.name.clone(),
                severity: self.spec.severity.into(),
                file_id: view.file_id,
                range: m.range,
                message,
                type_proof,
                fix,
            });
        }
        diagnostics
    }
}

fn format_audit_card_message(spec: &RefasterRuleSpec, base_message: &str) -> String {
    let mut out = base_message.to_string();
    if let Some(ref reason) = spec.manual_reason
        && !reason.trim().is_empty()
    {
        out.push_str("\n  Why Manual:  ");
        out.push_str(reason.trim());
    }
    if !spec.checklist.is_empty() {
        out.push_str("\n  Dev Checks:");
        for (idx, item) in spec.checklist.iter().enumerate() {
            out.push_str(&format!("\n               [{}] {}", idx + 1, item.trim()));
        }
    }
    if let Some(ref url) = spec.reference_url
        && !url.trim().is_empty()
    {
        out.push_str("\n  Reference:   ");
        out.push_str(url.trim());
    }
    out
}

fn resolve_target_range(target: Option<&str>, m: &PatternMatch) -> Option<TextRange> {
    match target {
        None | Some("") | Some("$MATCH") => Some(m.range),
        Some(raw) => {
            let clean = raw
                .trim()
                .strip_prefix("$$$")
                .or_else(|| raw.trim().strip_prefix('$'))
                .unwrap_or_else(|| raw.trim());
            m.captures.get(clean).map(|c| c.range)
        }
    }
}

/// Evaluates purely syntactic/lexical guards (`metavar_regex`, `metavar_not_regex`,
/// `file_contains_regex`, `file_not_contains_regex`) without requiring a semantic type oracle.
/// Semantic guards return `true` here so inline `rules test` remains backward-compatible.
pub(crate) fn passes_syntactic_guards(
    spec: &RefasterRuleSpec,
    m: &PatternMatch,
    source: &str,
) -> bool {
    let mut stripped_cache: Option<String> = None;
    for guard in &spec.guards {
        match guard {
            RefasterGuard::MetavarRegex { target, regex } => {
                let Some(span) = resolve_target_range(target.as_deref(), m) else {
                    return false;
                };
                let Some(text) = source.get(span.start.0 as usize..span.end.0 as usize) else {
                    return false;
                };
                let Ok(re) = compile_cached_regex(regex) else {
                    return false;
                };
                if !re.is_match(text) {
                    return false;
                }
            }
            RefasterGuard::MetavarNotRegex { target, regex } => {
                let Some(span) = resolve_target_range(target.as_deref(), m) else {
                    return false;
                };
                let Some(text) = source.get(span.start.0 as usize..span.end.0 as usize) else {
                    return false;
                };
                let Ok(re) = compile_cached_regex(regex) else {
                    return false;
                };
                if re.is_match(text) {
                    return false;
                }
            }
            RefasterGuard::FileContainsRegex {
                regex,
                strip_comments_and_strings: guard_strip,
            } => {
                let Ok(re) = compile_cached_regex(regex) else {
                    return false;
                };
                let haystack = if *guard_strip || spec.strip_comments_and_strings {
                    stripped_cache
                        .get_or_insert_with(|| strip_comments_and_strings(source, spec.language))
                        .as_str()
                } else {
                    source
                };
                if !re.is_match(haystack) {
                    return false;
                }
            }
            RefasterGuard::FileNotContainsRegex {
                regex,
                strip_comments_and_strings: guard_strip,
            } => {
                let Ok(re) = compile_cached_regex(regex) else {
                    return false;
                };
                let haystack = if *guard_strip || spec.strip_comments_and_strings {
                    stripped_cache
                        .get_or_insert_with(|| strip_comments_and_strings(source, spec.language))
                        .as_str()
                } else {
                    source
                };
                if re.is_match(haystack) {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

fn evaluate_guards(
    guards: &[RefasterGuard],
    rule_strip_comments_and_strings: bool,
    stripped_source: Option<&str>,
    m: &PatternMatch,
    view: &AnalysisView<'_>,
) -> Option<(Option<serde_json::Value>, bool)> {
    if guards.is_empty() {
        return Some((None, false));
    }

    let mut proof_map = serde_json::Map::new();
    let mut force_unsafe = false;
    for guard in guards {
        match guard {
            RefasterGuard::FqnameIn { target, allowed } => {
                let span = resolve_target_range(target.as_deref(), m)?;
                let resolved = query_fqname_on_or_callee(view, span)?;
                if !allowed.iter().any(|a| a == &resolved) {
                    return None;
                }
                proof_map.insert(
                    "resolved_fqname".to_string(),
                    serde_json::Value::String(resolved),
                );
            }
            RefasterGuard::TypeAssignableTo {
                target,
                expected_type,
            } => {
                let span = resolve_target_range(Some(target), m)?;
                let actual = view.oracle.type_of(view.file_id, span);
                if actual.is_unknown_or_any() {
                    // Enforce `R03`: Zero-False-Positive Soundness
                    return None;
                }
                let expected = parse_expected_canonical_type(expected_type);
                if view.oracle.is_subtype(&actual, &expected) != TriState::Yes {
                    return None;
                }
                proof_map.insert(
                    format!("type_of_{}", target.trim_start_matches('$')),
                    serde_json::Value::String(actual.display_short()),
                );
            }
            RefasterGuard::Purity { target, expected } => {
                let span = resolve_target_range(Some(target), m)?;
                let actual = view.oracle.expression_purity(view.file_id, span);
                let required: Purity = (*expected).into();
                if actual > required {
                    return None;
                }
                proof_map.insert(
                    format!("purity_of_{}", target.trim_start_matches('$')),
                    serde_json::Value::String(format!("{actual:?}")),
                );
            }
            RefasterGuard::CallableAcceptsKwarg {
                target,
                kwarg,
                expected,
            } => {
                let span = resolve_target_range(Some(target), m)?;
                let callee_ty = view.oracle.type_of(view.file_id, span);
                if callee_ty.is_unknown_or_any() {
                    // Enforce `R03`: suppress rather than guess when callable signature is unknown
                    return None;
                }
                let CanonicalType::Callable {
                    params,
                    has_var_kwargs,
                    ..
                } = callee_ty
                else {
                    return None;
                };
                let accepts = has_var_kwargs || params.iter().any(|p| p.name == *kwarg);
                if accepts != *expected {
                    return None;
                }
                proof_map.insert(
                    "callable_accepts_kwarg".to_string(),
                    serde_json::json!({
                        "kwarg": kwarg,
                        "accepts": accepts,
                        "has_var_kwargs": has_var_kwargs,
                    }),
                );
            }
            RefasterGuard::InsideAsyncDef { expected } => {
                let is_async = is_span_inside_async_def(view.tree, m.range);
                if is_async != *expected {
                    return None;
                }
                proof_map.insert(
                    "inside_async_def".to_string(),
                    serde_json::Value::Bool(is_async),
                );
            }
            RefasterGuard::InsideSubclassOf { expected_type } => {
                let expected = parse_expected_canonical_type(expected_type);
                let matched_cls = find_enclosing_subclass(view, m.range, &expected)?;
                proof_map.insert(
                    "enclosing_subclass".to_string(),
                    serde_json::Value::String(matched_cls),
                );
            }
            RefasterGuard::NotOverriddenBelow {
                target,
                method,
                base_type,
                downgrade_to_unsafe,
            } => {
                let span = resolve_target_range(Some(target), m)?;
                let risk = view
                    .oracle
                    .method_override_risk(view.file_id, span, method, base_type);
                match risk {
                    OverrideRisk::SealedEquivalent => {
                        proof_map.insert(
                            "override_risk".to_string(),
                            serde_json::Value::String("SealedEquivalent".to_string()),
                        );
                    }
                    OverrideRisk::PolymorphicOrOverridden | OverrideRisk::Unknown => {
                        if !*downgrade_to_unsafe {
                            return None;
                        }
                        force_unsafe = true;
                        proof_map.insert(
                            "override_risk".to_string(),
                            serde_json::Value::String(format!("{risk:?}")),
                        );
                    }
                }
            }
            RefasterGuard::NotInsideWith { callees } => {
                if is_span_inside_matching_with(view, m.range, callees) {
                    return None;
                }
                proof_map.insert("not_inside_with".to_string(), serde_json::json!(callees));
            }
            RefasterGuard::MetavarRegex { target, regex } => {
                let span = resolve_target_range(target.as_deref(), m)?;
                let text = view
                    .tree
                    .source
                    .get(span.start.0 as usize..span.end.0 as usize)?;
                let re = compile_cached_regex(regex).ok()?;
                if !re.is_match(text) {
                    return None;
                }
                proof_map.insert("metavar_regex".to_string(), serde_json::json!(regex));
            }
            RefasterGuard::MetavarNotRegex { target, regex } => {
                let span = resolve_target_range(target.as_deref(), m)?;
                let text = view
                    .tree
                    .source
                    .get(span.start.0 as usize..span.end.0 as usize)?;
                let re = compile_cached_regex(regex).ok()?;
                if re.is_match(text) {
                    return None;
                }
                proof_map.insert("metavar_not_regex".to_string(), serde_json::json!(regex));
            }
            RefasterGuard::FileContainsRegex {
                regex,
                strip_comments_and_strings: guard_strip,
            } => {
                let re = compile_cached_regex(regex).ok()?;
                let haystack = if *guard_strip || rule_strip_comments_and_strings {
                    stripped_source.unwrap_or(&view.tree.source)
                } else {
                    &view.tree.source
                };
                if !re.is_match(haystack) {
                    return None;
                }
                proof_map.insert("file_contains_regex".to_string(), serde_json::json!(regex));
            }
            RefasterGuard::FileNotContainsRegex {
                regex,
                strip_comments_and_strings: guard_strip,
            } => {
                let re = compile_cached_regex(regex).ok()?;
                let haystack = if *guard_strip || rule_strip_comments_and_strings {
                    stripped_source.unwrap_or(&view.tree.source)
                } else {
                    &view.tree.source
                };
                if re.is_match(haystack) {
                    return None;
                }
                proof_map.insert(
                    "file_not_contains_regex".to_string(),
                    serde_json::json!(regex),
                );
            }
        }
    }

    if proof_map.is_empty() {
        Some((None, force_unsafe))
    } else {
        Some((Some(serde_json::Value::Object(proof_map)), force_unsafe))
    }
}

fn is_span_inside_matching_with(
    view: &AnalysisView<'_>,
    span: TextRange,
    callees: &[String],
) -> bool {
    for node in view.tree.iter_nodes() {
        if node.kind != NodeKind::With || !node.range.contains_range(span) {
            continue;
        }
        let Some(NodeMeta::With(with_meta)) = view.tree.node_meta(node.id) else {
            continue;
        };
        for item in &with_meta.items {
            let resolved_fqn = query_fqname_on_or_callee(view, item.context_expr_range);
            let raw_callee = item
                .context_expr_range
                .slice(&view.tree.source)
                .map(|s| s.split('(').next().unwrap_or(s).trim());
            for want in callees {
                if resolved_fqn.as_deref() == Some(want.as_str()) {
                    return true;
                }
                if !want.contains('.') {
                    if resolved_fqn.as_deref().and_then(|f| f.rsplit('.').next())
                        == Some(want.as_str())
                    {
                        return true;
                    }
                    if raw_callee.and_then(|r| r.rsplit('.').next()) == Some(want.as_str()) {
                        return true;
                    }
                } else if raw_callee == Some(want.as_str()) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_span_inside_async_def(tree: &CanonicalSyntaxTree, span: TextRange) -> bool {
    let mut best: Option<(u32, NodeKind)> = None;
    for node in tree.iter_nodes() {
        if matches!(
            node.kind,
            NodeKind::FunctionDef | NodeKind::AsyncFunctionDef
        ) && node.range.contains_range(span)
        {
            let len = node.range.len();
            if best.is_none_or(|(prev_len, _)| len <= prev_len) {
                best = Some((len, node.kind));
            }
        }
    }
    matches!(best, Some((_, NodeKind::AsyncFunctionDef)))
}

fn find_enclosing_subclass(
    view: &AnalysisView<'_>,
    span: TextRange,
    expected: &CanonicalType,
) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for node in view.tree.iter_nodes() {
        if node.kind == NodeKind::ClassDef && node.range.contains_range(span) {
            let cls_ty = view.oracle.type_of(view.file_id, node.range);
            if !cls_ty.is_unknown_or_any()
                && view.oracle.is_subtype(&cls_ty, expected) == TriState::Yes
            {
                let len = node.range.len();
                if best.as_ref().is_none_or(|(prev_len, _)| len <= *prev_len) {
                    best = Some((len, cls_ty.display_short()));
                }
            }
        }
    }
    best.map(|(_, fqn)| fqn)
}

fn query_fqname_on_or_callee(view: &AnalysisView<'_>, span: TextRange) -> Option<String> {
    if let Some(direct) = view.oracle.resolve_fqname(view.file_id, span) {
        return Some(direct);
    }
    // If `span` covers a full `Call` expression (`pkg.func(...)`), inspect its callee prefix before `(`
    let slice = span.slice(&view.tree.source)?;
    let open_paren = slice.find('(')?;
    let callee_len = slice[..open_paren].trim_end().len() as u32;
    if callee_len == 0 {
        return None;
    }
    let callee_range = TextRange::new(span.start.0, span.start.0 + callee_len);
    view.oracle.resolve_fqname(view.file_id, callee_range)
}

fn min_subsequent_line_indent(s: &str) -> Option<usize> {
    s.split('\n')
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.len() - line.trim_start_matches([' ', '\t']).len())
        .min()
}

/// Auto-reindents multi-line Refaster replacement templates to match the matched
/// site's leading indentation whenever `indent` is non-empty, the template does not
/// manage indentation manually via `$INDENT`, and the template is not already
/// pre-indented relative to `pattern` (backward compatibility with legacy rules).
fn reindent_multiline_replacement(
    rendered: &str,
    template: &str,
    pattern: &str,
    indent: &str,
) -> String {
    if indent.is_empty() || !rendered.contains('\n') || template.contains("$INDENT") {
        return rendered.to_string();
    }
    if let (Some(pat_min), Some(rep_min)) = (
        min_subsequent_line_indent(pattern),
        min_subsequent_line_indent(template),
    ) && rep_min >= pat_min + indent.len()
    {
        return rendered.to_string();
    }
    let mut out = String::with_capacity(rendered.len() + indent.len() * 8);
    for (idx, line) in rendered.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
            if !line.trim().is_empty() {
                out.push_str(indent);
            }
        }
        out.push_str(line);
    }
    out
}

/// Enforces `R05` (Purity-Guarded Metavariable Duplication):
/// If any captured metavariable (`$VAR` or `$$$ARGS`) is referenced 2 or more times in `template`,
/// its `expression_purity` MUST equal `Purity::Pure`; otherwise no `Fix` is emitted so impure
/// expressions are never duplicated!
fn build_purity_guarded_fix(
    spec: &RefasterRuleSpec,
    template: &str,
    m: &PatternMatch,
    view: &AnalysisView<'_>,
) -> Option<Fix> {
    let counts = count_template_metavar_occurrences(template);
    let mut walrus_vars: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (var_name, &count) in &counts {
        if count >= 2 {
            let cap = m.captures.get(var_name)?;
            let purity = view.oracle.expression_purity(view.file_id, cap.range);
            if purity != Purity::Pure {
                if spec.bind_impure_once {
                    walrus_vars.insert(var_name.clone());
                } else {
                    return None;
                }
            }
        }
    }

    let indent = view.tree.line_indent_at(m.range.start);
    let raw_rendered = interpolate_replacement(
        template,
        &m.captures,
        &view.tree.source,
        indent,
        &walrus_vars,
    );
    let rendered = reindent_multiline_replacement(&raw_rendered, template, &spec.pattern, indent);
    let title = spec
        .fix_title
        .clone()
        .unwrap_or_else(|| format!("Apply Refaster rewrite `{}`", spec.id));

    let mut edits = vec![Edit {
        range: m.range,
        replacement: rendered,
    }];

    // Multi-Span Class Recipes: emit coordinated non-overlapping companion edits in the same Fix.
    if !spec.companion_edits.is_empty()
        && let Some(matcher) = view.pattern_matcher
    {
        let empty_walrus = std::collections::HashSet::new();
        for comp in &spec.companion_edits {
            let mut comp_matches = matcher
                .find_matches(&view.tree.source, &comp.pattern)
                .unwrap_or_default();
            // Fallback for class-member declarations (e.g. TS `#buffer: Uint8Array;`)
            // that are not valid standalone top-level statements in tree-sitter.
            if comp_matches.is_empty() && !comp.pattern.contains('$') && !comp.pattern.is_empty() {
                let mut search_from = 0usize;
                while let Some(rel) = view.tree.source[search_from..].find(&comp.pattern) {
                    let start = search_from + rel;
                    let end = start + comp.pattern.len();
                    comp_matches.push(PatternMatch {
                        range: TextRange::new(start as u32, end as u32),
                        captures: HashMap::new(),
                    });
                    search_from = end;
                }
            }
            for cm in comp_matches {
                let overlaps = edits
                    .iter()
                    .any(|e| cm.range.start < e.range.end && e.range.start < cm.range.end);
                if overlaps {
                    continue;
                }
                let mut merged_captures = m.captures.clone();
                for (k, v) in cm.captures {
                    merged_captures.insert(k, v);
                }
                let comp_indent = view.tree.line_indent_at(cm.range.start);
                let comp_raw = interpolate_replacement(
                    &comp.replace,
                    &merged_captures,
                    &view.tree.source,
                    comp_indent,
                    &empty_walrus,
                );
                let comp_rendered = reindent_multiline_replacement(
                    &comp_raw,
                    &comp.replace,
                    &comp.pattern,
                    comp_indent,
                );
                edits.push(Edit {
                    range: cm.range,
                    replacement: comp_rendered,
                });
            }
        }
        edits.sort_by_key(|e| (e.range.start, e.range.end));
    }

    Some(Fix {
        title,
        edits,
        required_imports: spec.imports.clone(),
        applicability: spec.applicability.into(),
    })
}

pub fn count_template_metavar_occurrences(template: &str) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    let bytes = template.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"$$$") {
            let start = i + 3;
            let mut end = start;
            while end < bytes.len() && is_metavar_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                let name = &template[start..end];
                if name != "INDENT" {
                    *counts.entry(name.to_string()).or_insert(0) += 1;
                }
                i = end;
                continue;
            }
        } else if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && is_metavar_char(bytes[end]) {
                end += 1;
            }
            if end > start && bytes[start].is_ascii_uppercase() {
                let name = &template[start..end];
                if name != "INDENT" {
                    *counts.entry(name.to_string()).or_insert(0) += 1;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    counts
}

fn interpolate_template(
    template: &str,
    captures: &HashMap<String, CapturedMetavar>,
    source: &str,
) -> String {
    interpolate_replacement(
        template,
        captures,
        source,
        "",
        &std::collections::HashSet::new(),
    )
}

fn interpolate_replacement(
    template: &str,
    captures: &HashMap<String, CapturedMetavar>,
    source: &str,
    indent: &str,
    walrus_vars: &std::collections::HashSet<String>,
) -> String {
    let mut out = String::with_capacity(template.len() + 32);
    let mut seen_walrus: std::collections::HashSet<String> = std::collections::HashSet::new();
    let bytes = template.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"$$$") {
            let start = i + 3;
            let mut end = start;
            while end < bytes.len() && is_metavar_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                let name = &template[start..end];
                if let Some(cap) = captures.get(name) {
                    let slice = cap.range.slice(source).unwrap_or("");
                    if slice.is_empty() {
                        trim_dangling_comma_before_empty_variadic(&mut out);
                    } else {
                        out.push_str(slice);
                    }
                    i = end;
                    continue;
                }
            }
        } else if bytes[i] == b'$' {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && is_metavar_char(bytes[end]) {
                end += 1;
            }
            if end > start && bytes[start].is_ascii_uppercase() {
                let name = &template[start..end];
                if name == "INDENT" {
                    out.push_str(indent);
                    i = end;
                    continue;
                }
                if let Some(cap) = captures.get(name) {
                    let slice = cap.range.slice(source).unwrap_or("");
                    if walrus_vars.contains(name) {
                        let binding = format!("_riffty_{}", name.to_ascii_lowercase());
                        if seen_walrus.insert(name.to_string()) {
                            out.push_str(&format!("({binding} := {slice})"));
                        } else {
                            out.push_str(&binding);
                        }
                    } else {
                        out.push_str(slice);
                    }
                    i = end;
                    continue;
                }
            }
        }
        let ch = template[i..].chars().next().expect("valid UTF-8");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn trim_dangling_comma_before_empty_variadic(out: &mut String) {
    let trimmed_spaces = out.trim_end_matches(' ');
    if let Some(without_comma) = trimmed_spaces.strip_suffix(',') {
        out.truncate(without_comma.len());
    }
}

fn parse_expected_canonical_type(raw: &str) -> CanonicalType {
    CanonicalType::parse_type_expr(raw)
}

const fn is_metavar_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use riffty_adapter_ast_grep::AstGrepAdapter;
    use riffty_adapter_ruff_ast::{RuffAstAdapter, RuffImportAdapter};
    use riffty_adapter_ty::TyOracleAdapter;
    use riffty_core::{FileId, WorkspaceFile};
    use riffty_pipeline::{PipelineConfig, RifftyEngine};

    use super::*;

    #[test]
    fn r05_refaster_blocks_metavar_duplication_when_impure_and_allows_when_pure() {
        let yaml = r#"
rules:
  - id: RFT-YAML-001
    name: clamp-zero-floor
    severity: warning
    applicability: safe
    message: "Replace ternary zero-clamp on `$X` with `max(0, $X)`"
    pattern: "$X if $X > 0 else 0"
    guards:
      - kind: type_assignable_to
        target: "$X"
        expected_type: int
    replace: "max(0, $X)"
  - id: RFT-YAML-002
    name: square-via-mul
    severity: info
    applicability: safe
    message: "Square `$VAL` directly"
    pattern: "pow($VAL, 2)"
    guards:
      - kind: type_assignable_to
        target: "$VAL"
        expected_type: int
    replace: "($VAL * $VAL)"
"#;
        let rules = RefasterYamlRule::from_yaml_str(yaml).expect("valid YAML");

        let py_src = concat!(
            "def next_counter() -> int:\n",
            "    return 3\n",
            "\n",
            "def compute(n: int) -> tuple[int, int]:\n",
            "    pure_sq = pow(n, 2)\n",
            "    impure_sq = pow(next_counter(), 2)\n",
            "    return (pure_sq, impure_sq)\n",
        );

        let parser = RuffAstAdapter;
        let oracle = TyOracleAdapter::new();
        let import_mgr = RuffImportAdapter;
        let matcher = AstGrepAdapter;
        let engine = RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        };

        let results = engine
            .run_workspace(
                &[WorkspaceFile {
                    file_id: FileId(1),
                    path: PathBuf::from("sample.py"),
                    relative_path: "sample.py".to_string(),
                    source: py_src.to_string(),
                }],
                PipelineConfig {
                    apply_fixes: true,
                    allow_unsafe_fixes: false,
                    max_passes: 5,
                },
                None,
            )
            .expect("pipeline ok");

        let final_src = &results[0].final_source;
        // Pure variable `n` WAS rewritten (`(n * n)`)
        assert!(final_src.contains("pure_sq = (n * n)"), "got:\n{final_src}");
        // Impure call `next_counter()` was NEVER duplicated (`pow(next_counter(), 2)` preserved!)
        assert!(
            final_src.contains("impure_sq = pow(next_counter(), 2)"),
            "R05 violated! Impure call duplicated:\n{final_src}"
        );
    }

    #[test]
    fn r05_plus_bind_impure_once_lowers_duplicated_impure_call_to_walrus() {
        let yaml = r#"
rules:
  - id: RFT-POW-WALRUS
    name: pow-to-mul-walrus
    severity: warning
    applicability: safe
    bind_impure_once: true
    message: "Use `x * x` (with walrus binding for impure expressions) instead of `pow(x, 2)`."
    pattern: "pow($X, 2)"
    replace: "($X * $X)"
"#;
        let rules = RefasterYamlRule::from_yaml_str(yaml).expect("valid yaml");
        let source = concat!(
            "counter = 0\n",
            "def next_counter() -> int:\n",
            "    global counter\n",
            "    counter += 1\n",
            "    return counter\n\n",
            "def compute(n: int) -> tuple[int, int]:\n",
            "    pure_sq = pow(n, 2)\n",
            "    impure_sq = pow(next_counter(), 2)\n",
            "    return (pure_sq, impure_sq)\n",
        );

        let parser = RuffAstAdapter;
        let oracle = TyOracleAdapter::new();
        let import_mgr = RuffImportAdapter;
        let matcher = AstGrepAdapter;
        let engine = RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        };

        let results = engine
            .run_workspace(
                &[WorkspaceFile {
                    file_id: FileId(1),
                    path: PathBuf::from("app.py"),
                    relative_path: "app.py".to_string(),
                    source: source.to_string(),
                }],
                PipelineConfig {
                    apply_fixes: true,
                    allow_unsafe_fixes: false,
                    max_passes: 5,
                },
                None,
            )
            .expect("pipeline ok");

        let final_src = &results[0].final_source;
        assert!(final_src.contains("pure_sq = (n * n)"), "got:\n{final_src}");
        assert!(
            final_src.contains("impure_sq = ((_riffty_x := next_counter()) * _riffty_x)"),
            "Expected walrus binding for impure call, got:\n{final_src}"
        );
    }

    #[test]
    fn refaster_inside_subclass_of_guard_solves_bump_pydantic_issue_50_without_false_positive() {
        let yaml = r#"
rules:
  - id: RFT-PYD-205
    name: pydantic-v2-inner-config-orm-mode
    severity: warning
    applicability: safe
    message: "Pydantic v1 inner `class Config: orm_mode = True` is deprecated; use `model_config = ConfigDict(from_attributes=True)`."
    pattern: |
      class Config:
          orm_mode = True
    guards:
      - kind: inside_subclass_of
        expected_type: "pydantic.BaseModel"
    replace: "model_config = ConfigDict(from_attributes=True)"
    imports:
      - module: pydantic
        symbol: ConfigDict
"#;
        let rules = RefasterYamlRule::from_yaml_str(yaml).expect("valid YAML");

        let base_src = concat!(
            "from pydantic import BaseModel\n",
            "\n",
            "class DomainEntity(BaseModel):\n",
            "    id: int\n",
            "\n",
            "class Controller:\n",
            "    pass\n",
        );
        let app_src = concat!(
            "from base import Controller, DomainEntity\n",
            "\n",
            "class UserResponse(DomainEntity):\n",
            "    class Config:\n",
            "        orm_mode = True\n",
            "\n",
            "class MyController(Controller):\n",
            "    class Config:\n",
            "        orm_mode = True\n",
        );

        let parser = RuffAstAdapter;
        let oracle = TyOracleAdapter::new();
        let import_mgr = RuffImportAdapter;
        let matcher = AstGrepAdapter;
        let engine = RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        };

        let results = engine
            .run_workspace(
                &[
                    WorkspaceFile {
                        file_id: FileId(1),
                        path: PathBuf::from("base.py"),
                        relative_path: "base.py".to_string(),
                        source: base_src.to_string(),
                    },
                    WorkspaceFile {
                        file_id: FileId(2),
                        path: PathBuf::from("app.py"),
                        relative_path: "app.py".to_string(),
                        source: app_src.to_string(),
                    },
                ],
                PipelineConfig {
                    apply_fixes: true,
                    allow_unsafe_fixes: false,
                    max_passes: 5,
                },
                None,
            )
            .expect("pipeline ok");

        let final_app = &results[1].final_source;
        assert!(
            final_app.contains("class UserResponse(DomainEntity):\n    model_config = ConfigDict(from_attributes=True)"),
            "Expected BaseModel subclass inner Config to migrate:\n{final_app}"
        );
        assert!(
            final_app.contains(
                "class MyController(Controller):\n    class Config:\n        orm_mode = True"
            ),
            "Expected non-Pydantic Controller inner Config to remain untouched (#50):\n{final_app}"
        );
    }

    #[test]
    fn r17_not_overridden_below_downgrades_polymorphic_compat_and_auto_heals_closed_concrete() {
        let yaml = r#"
rules:
  - id: RFT-LC-38054-DICT
    name: langchain-pydantic-v2-model-dump
    severity: warning
    applicability: safe
    message: "Migrate `$MODEL.dict()` to `.model_dump()`."
    pattern: "$MODEL.dict($$$ARGS)"
    guards:
      - kind: type_assignable_to
        target: "$MODEL"
        expected_type: "pydantic.BaseModel"
      - kind: not_overridden_below
        target: "$MODEL"
        method: "dict"
        base_type: "pydantic.BaseModel"
        downgrade_to_unsafe: true
      - kind: not_inside_with
        callees:
          - "suppress_deprecation"
    replace: "$MODEL.model_dump($$$ARGS)"
"#;
        let rules = RefasterYamlRule::from_yaml_str(yaml).expect("valid YAML");

        let py_src = concat!(
            "from contextlib import contextmanager\n",
            "from pydantic import BaseModel\n",
            "\n",
            "@contextmanager\n",
            "def suppress_deprecation():\n",
            "    yield\n",
            "\n",
            "class BasePromptTemplate(BaseModel):\n",
            "    def _dict_for_compat(self, **kwargs):\n",
            "        return self.dict(**kwargs)\n",
            "\n",
            "class PromptTemplate(BasePromptTemplate):\n",
            "    def dict(self, **kwargs):\n",
            "        d = super().dict(**kwargs)\n",
            "        d['_type'] = 'prompt'\n",
            "        return d\n",
            "\n",
            "class ToolSpec(BaseModel):\n",
            "    name: str\n",
            "\n",
            "def export(spec: ToolSpec, prompt: BasePromptTemplate):\n",
            "    with suppress_deprecation():\n",
            "        legacy = spec.dict()\n",
            "    clean = spec.dict(exclude_none=True)\n",
            "    poly = prompt.dict()\n",
            "    return legacy, clean, poly\n",
        );

        let parser = RuffAstAdapter;
        let oracle = TyOracleAdapter::new();
        let import_mgr = RuffImportAdapter;
        let matcher = AstGrepAdapter;
        let engine = RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        };

        let results = engine
            .run_workspace(
                &[WorkspaceFile {
                    file_id: FileId(1),
                    path: PathBuf::from("prompts.py"),
                    relative_path: "prompts.py".to_string(),
                    source: py_src.to_string(),
                }],
                PipelineConfig {
                    apply_fixes: true,
                    allow_unsafe_fixes: false,
                    max_passes: 5,
                },
                None,
            )
            .expect("pipeline ok");

        let res = &results[0];
        // 1. Closed concrete `spec.dict(exclude_none=True)` WAS safely auto-rewritten!
        assert!(
            res.final_source
                .contains("clean = spec.model_dump(exclude_none=True)"),
            "Closed concrete BaseModel instance should auto-migrate:\n{}",
            res.final_source
        );
        // 2. Suppressed `with suppress_deprecation(): legacy = spec.dict()` was NOT rewritten or flagged!
        assert!(
            res.final_source.contains("legacy = spec.dict()"),
            "not_inside_with should suppress rewrite inside suppression context:\n{}",
            res.final_source
        );
        // 3. Polymorphic `self.dict(**kwargs)` and `prompt.dict()` were NOT rewritten under safe `--fix`,
        //    and remain as `Applicability::Unsafe` diagnostics!
        assert!(
            res.final_source.contains("return self.dict(**kwargs)")
                && res.final_source.contains("poly = prompt.dict()"),
            "Polymorphic dispatch sites must NOT be overwritten under safe --fix:\n{}",
            res.final_source
        );
        assert_eq!(res.remaining_diagnostics.len(), 2);
        for d in &res.remaining_diagnostics {
            assert_eq!(
                d.fix.as_ref().map(|f| f.applicability),
                Some(Applicability::Unsafe)
            );
        }
    }

    #[test]
    fn issue_6_refaster_type_assignable_to_handles_variadic_tuples_and_covariant_sequence_abcs() {
        let yaml = r#"
rules:
  - id: RFT-YAML-TUPLE-VAR
    name: join-variadic-str-tuple
    severity: info
    applicability: safe
    message: "Join variadic or fixed str tuple `$PARTS` directly."
    pattern: "consume_parts($PARTS)"
    guards:
      - kind: type_assignable_to
        target: "$PARTS"
        expected_type: "tuple[str, ...]"
    replace: "':'.join($PARTS)"
  - id: RFT-YAML-SEQ-STR
    name: join-str-sequence
    severity: info
    applicability: safe
    message: "Normalize `Sequence[str]` `$SEQ`."
    pattern: "consume_seq($SEQ)"
    guards:
      - kind: type_assignable_to
        target: "$SEQ"
        expected_type: "Sequence[str]"
    replace: "','.join($SEQ)"
"#;
        let rules = RefasterYamlRule::from_yaml_str(yaml).expect("valid YAML");

        let py_src = concat!(
            "def consume_parts(x: object) -> str:\n",
            "    return ''\n",
            "\n",
            "def consume_seq(x: object) -> str:\n",
            "    return ''\n",
            "\n",
            "def run(\n",
            "    annotated_var: tuple[str, ...],\n",
            "    fixed_pair: tuple[str, str],\n",
            "    str_list: list[str],\n",
            "    int_tuple: tuple[int, ...],\n",
            "    line: str,\n",
            ") -> None:\n",
            "    inferred_var = tuple(line.split(':'))\n",
            "    a = consume_parts(annotated_var)\n",
            "    b = consume_parts(inferred_var)\n",
            "    c = consume_parts(fixed_pair)\n",
            "    d = consume_parts(int_tuple)\n",
            "    e = consume_seq(fixed_pair)\n",
            "    f = consume_seq(str_list)\n",
            "    g = consume_seq(int_tuple)\n",
            "    _ = (a, b, c, d, e, f, g)\n",
        );

        let parser = RuffAstAdapter;
        let oracle = TyOracleAdapter::new();
        let import_mgr = RuffImportAdapter;
        let matcher = AstGrepAdapter;
        let engine = RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: Some(&matcher),
            rules,
        };

        let results = engine
            .run_workspace(
                &[WorkspaceFile {
                    file_id: FileId(1),
                    path: PathBuf::from("sample.py"),
                    relative_path: "sample.py".to_string(),
                    source: py_src.to_string(),
                }],
                PipelineConfig {
                    apply_fixes: true,
                    allow_unsafe_fixes: false,
                    max_passes: 5,
                },
                None,
            )
            .expect("pipeline ok");

        let out = &results[0].final_source;
        assert!(out.contains("a = ':'.join(annotated_var)"), "got:\n{out}");
        assert!(out.contains("b = ':'.join(inferred_var)"), "got:\n{out}");
        assert!(out.contains("c = ':'.join(fixed_pair)"), "got:\n{out}");
        assert!(out.contains("d = consume_parts(int_tuple)"), "got:\n{out}");
        assert!(out.contains("e = ','.join(fixed_pair)"), "got:\n{out}");
        assert!(out.contains("f = ','.join(str_list)"), "got:\n{out}");
        assert!(out.contains("g = consume_seq(int_tuple)"), "got:\n{out}");
    }

    #[test]
    fn req_m0_04_refaster_accepts_language_jsts_and_fixes_ts_tsx_js() {
        let yaml = r#"
rules:
  - id: JSTS-REF-001
    name: nan-equality-refaster
    language: jsts
    severity: error
    applicability: safe
    message: "Use Number.isNaN($X) instead of $X === NaN"
    pattern: "$X === NaN"
    replace: "Number.isNaN($X)"
"#;
        let rules = RefasterYamlRule::jsts_rules_from_str(yaml).expect("parse jsts yaml");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].language(), Language::JsTs);

        let mut registry = riffty_pipeline::AnalyzerRegistry::new();
        registry.register(JsTsRefasterAnalyzer { rules });
        let orch = riffty_pipeline::WorkspaceOrchestrator {
            registry: &registry,
        };
        let files = vec![
            WorkspaceFile {
                file_id: FileId(1),
                path: PathBuf::from("src/math.ts"),
                relative_path: "src/math.ts".to_string(),
                source: "export function bad(x: number): boolean { return x === NaN; }\n"
                    .to_string(),
            },
            WorkspaceFile {
                file_id: FileId(2),
                path: PathBuf::from("src/View.tsx"),
                relative_path: "src/View.tsx".to_string(),
                source: "export const C = ({ n }: { n: number }) => <span>{n === NaN}</span>;\n"
                    .to_string(),
            },
        ];

        let out = orch
            .run(
                Path::new("."),
                &files,
                &[],
                PipelineConfig {
                    apply_fixes: true,
                    allow_unsafe_fixes: false,
                    max_passes: 5,
                },
                None,
            )
            .expect("orchestrator ok");

        assert_eq!(out.provenance.len(), 1);
        assert_eq!(out.provenance[0].language, Language::JsTs);
        assert!(
            out.files[0]
                .final_source
                .contains("return Number.isNaN(x);")
        );
        assert!(
            out.files[1]
                .final_source
                .contains("<span>{Number.isNaN(n)}</span>")
        );
    }

    #[test]
    fn desugars_pack_defaults_rename_methods_and_rename_imports() {
        let yaml = r#"
pack: pydantic-v1-to-v2
defaults:
  language: python
  severity: warning
  applicability: safe
  target_type: pydantic.BaseModel
rename_methods:
  dict: model_dump
  parse_obj: model_validate
rename_imports:
  legacy_sdk.v1: company_sdk.v2
"#;
        let specs = RefasterYamlRule::load_specs_from_str(yaml).expect("parse sugar yaml");
        assert_eq!(specs.len(), 3);

        let dict_rule = specs
            .iter()
            .find(|s| s.id == "pydantic-v1-to-v2/dict-to-model-dump")
            .expect("dict rename rule");
        assert_eq!(dict_rule.pattern, "$TARGET.dict($$$ARGS)");
        assert_eq!(
            dict_rule.replace.as_deref(),
            Some("$TARGET.model_dump($$$ARGS)")
        );
        assert_eq!(dict_rule.guards.len(), 1);

        let imp_rule = specs
            .iter()
            .find(|s| s.id.contains("import-legacy-sdk-v1"))
            .expect("import rename rule");
        assert_eq!(imp_rule.pattern, "import legacy_sdk.v1");
        assert_eq!(imp_rule.replace.as_deref(), Some("import company_sdk.v2"));
    }

    #[test]
    fn extends_loads_parent_pack_and_detects_cycles() {
        let dir =
            std::env::temp_dir().join(format!("riffty_refaster_extends_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let base = dir.join("base.yml");
        let child = dir.join("child.yml");
        std::fs::write(
            &base,
            r#"
pack: base-pack
defaults:
  language: jsts
rename_methods:
  createChatCompletion: chat.completions.create
"#,
        )
        .unwrap();
        std::fs::write(
            &child,
            r#"
extends:
  - base.yml
rules:
  - id: CHILD-001
    name: child-rule
    language: jsts
    message: "child rule"
    pattern: "$X === NaN"
    replace: "Number.isNaN($X)"
"#,
        )
        .unwrap();

        let specs = RefasterYamlRule::load_specs_from_file(&child).expect("load child");
        assert_eq!(specs.len(), 2);
        assert_eq!(
            specs[0].id,
            "base-pack/createChatCompletion-to-chat.completions.create"
        );
        assert_eq!(specs[1].id, "CHILD-001");

        // Cyclic extends must fail cleanly
        let cyc_a = dir.join("cyc_a.yml");
        let cyc_b = dir.join("cyc_b.yml");
        std::fs::write(&cyc_a, "extends:\n  - cyc_b.yml\nrules: []\n").unwrap();
        std::fs::write(&cyc_b, "extends:\n  - cyc_a.yml\nrules: []\n").unwrap();
        let err = RefasterYamlRule::load_specs_from_file(&cyc_a).unwrap_err();
        assert!(err.contains("cyclic"), "got: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_rule_specs_detects_duplicate_ids_patterns_and_conflicts() {
        let yaml = r#"
rules:
  - id: DUP-1
    name: first
    message: "m1"
    pattern: "$X.dict($$$ARGS)"
    replace: "$X.model_dump($$$ARGS)"
  - id: DUP-1
    name: dup-id
    message: "m2"
    pattern: "$Y.foo()"
    replace: "$Y.bar()"
  - id: DUP-PAT
    name: dup-pattern
    message: "m3"
    pattern: "$X.dict($$$ARGS)"
    replace: "$X.model_dump($$$ARGS)"
  - id: CONFLICT-PAT
    name: conflict-pattern
    message: "m4"
    pattern: "$X.dict($$$ARGS)"
    replace: "$X.to_dict($$$ARGS)"
"#;
        let specs = RefasterYamlRule::load_specs_from_str(yaml).unwrap();
        let issues = validate_rule_specs(&specs);
        assert!(
            issues
                .iter()
                .any(|i| i.kind == RuleValidationKind::DuplicateId),
            "got: {issues:#?}"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.kind == RuleValidationKind::DuplicatePattern),
            "got: {issues:#?}"
        );
        assert!(
            issues
                .iter()
                .any(|i| i.kind == RuleValidationKind::ConflictingReplacement),
            "got: {issues:#?}"
        );
    }

    #[test]
    fn validate_yaml_paths_strict_enforces_required_facet_metadata() {
        let dir = std::env::temp_dir().join(format!(
            "riffty_strict_facets_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("facets.yml");
        std::fs::write(
            &file,
            r#"
rules:
  - id: FACET-MISS-001
    name: missing-facets
    language: python
    message: "Missing facet attributes"
    pattern: "old_fn($X)"
  - id: FACET-OK-001
    name: complete-facets
    language: python
    intent: migration
    effect: compatibility
    confidence: high
    tags: [migration, deprecation]
    message: "Has all required facet attributes"
    pattern: "other_fn($X)"
"#,
        )
        .unwrap();

        let (count, non_strict_issues) = validate_yaml_paths(&[file.clone()]).unwrap();
        assert_eq!(count, 2);
        assert!(non_strict_issues.is_empty());

        let (strict_count, strict_issues) = validate_yaml_paths_strict(&[file], true).unwrap();
        assert_eq!(strict_count, 2);
        assert_eq!(strict_issues.len(), 1);
        assert_eq!(strict_issues[0].kind, RuleValidationKind::MissingMetadata);
        assert_eq!(strict_issues[0].rule_id, "FACET-MISS-001");
        assert!(strict_issues[0].detail.contains("intent, effect, confidence, tags"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_yaml_paths_strict_unique_reports_source_paths_and_passes_on_unique_sets() {
        let unique_dir =
            std::env::temp_dir().join(format!("riffty_strict_unique_ok_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&unique_dir);
        std::fs::create_dir_all(&unique_dir).unwrap();

        let file_a = unique_dir.join("a.yml");
        let file_b = unique_dir.join("b.yml");
        std::fs::write(
            &file_a,
            r#"
rules:
  - id: UNIQ-1
    name: rule-a
    message: "a"
    pattern: "$X.old_a()"
    replace: "$X.new_a()"
"#,
        )
        .unwrap();
        std::fs::write(
            &file_b,
            r#"
rules:
  - id: UNIQ-2
    name: rule-b
    message: "b"
    pattern: "$X.old_b()"
    replace: "$X.new_b()"
"#,
        )
        .unwrap();

        let (count, issues) = validate_yaml_paths(std::slice::from_ref(&unique_dir)).unwrap();
        assert_eq!(count, 2);
        assert!(issues.is_empty(), "expected 0 issues, got: {issues:#?}");

        // Now add a third file with a duplicate ID, duplicate pattern, and conflicting replacement
        let file_c = unique_dir.join("c.yml");
        std::fs::write(
            &file_c,
            r#"
rules:
  - id: UNIQ-1
    name: dup-id
    message: "dup id"
    pattern: "$X.old_c()"
    replace: "$X.new_c()"
  - id: UNIQ-3
    name: dup-pattern
    message: "dup pattern"
    pattern: "$X.old_a()"
    replace: "$X.new_a()"
  - id: UNIQ-4
    name: conflict-replace
    message: "conflict"
    pattern: "$X.old_b()"
    replace: "$X.other_b()"
"#,
        )
        .unwrap();

        let (count, issues) = validate_yaml_paths(std::slice::from_ref(&unique_dir)).unwrap();
        assert_eq!(count, 5);
        assert_eq!(issues.len(), 3, "got: {issues:#?}");

        let dup_id = issues
            .iter()
            .find(|i| i.kind == RuleValidationKind::DuplicateId)
            .expect("missing DuplicateId");
        assert_eq!(dup_id.source_path.as_ref(), Some(&file_c));
        assert_eq!(dup_id.other_source_path.as_ref(), Some(&file_a));
        assert!(dup_id.detail.contains("a.yml") && dup_id.detail.contains("c.yml"));

        let dup_pat = issues
            .iter()
            .find(|i| i.kind == RuleValidationKind::DuplicatePattern)
            .expect("missing DuplicatePattern");
        assert_eq!(dup_pat.source_path.as_ref(), Some(&file_c));
        assert_eq!(dup_pat.other_source_path.as_ref(), Some(&file_a));

        let conflict = issues
            .iter()
            .find(|i| i.kind == RuleValidationKind::ConflictingReplacement)
            .expect("missing ConflictingReplacement");
        assert_eq!(conflict.source_path.as_ref(), Some(&file_c));
        assert_eq!(conflict.other_source_path.as_ref(), Some(&file_b));

        let _ = std::fs::remove_dir_all(&unique_dir);
    }

    #[test]
    fn syntactic_regex_guards_work_in_evaluate_and_inline_tests() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("riffty_syntactic_guards_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("guards.yml");
        std::fs::write(
            &yaml_path,
            r#"pack: test-syntactic-guards
rules:
  - id: TEST-SYN-001
    language: python
    name: py-secret-var-guard
    severity: error
    applicability: manual_only
    message: "Plaintext secret in execute"
    pattern: "$CONN.execute($SQL, $PARAMS)"
    guards:
      - kind: metavar_regex
        target: "$SQL"
        regex: "(?i)\\b(INSERT\\s+INTO|UPDATE\\s+\\w+\\s+SET)\\b"
      - kind: metavar_regex
        target: "$PARAMS"
        regex: "(?i)\\b\\w*(secret|password|token|api_?key)\\w*\\b"
      - kind: metavar_not_regex
        target: "$PARAMS"
        regex: "(?i)(hash|bcrypt|argon2|pbkdf2|scrypt|fernet|encrypt|cipher|digest|hmac)"
    tests:
      must_match:
        - |
          def save(db, user, secret_val):
              db.execute("INSERT INTO secrets (u, s) VALUES (?, ?)", (user, secret_val))
      must_not_match:
        - |
          def save(db, user, password_hash):
              db.execute("INSERT INTO users (u, p) VALUES (?, ?)", (user, password_hash))
        - |
          def fetch(db, user):
              db.execute("SELECT secret FROM secrets WHERE u = ?", (user,))
  - id: TEST-SYN-002
    language: python
    name: py-file-regex-guard
    severity: warning
    applicability: manual_only
    message: "Missing body limit middleware"
    pattern: "zipfile.ZipFile($$$ARGS)"
    guards:
      - kind: file_contains_regex
        regex: "\\bUploadFile\\b"
      - kind: file_not_contains_regex
        regex: "(?i)(content[-_]length|\\b413\\b|MaxBodySize)"
    tests:
      must_match:
        - |
          import zipfile
          from fastapi import FastAPI, UploadFile
          async def f(file: UploadFile):
              with zipfile.ZipFile(file.file) as zf:
                  return zf.namelist()
      must_not_match:
        - |
          import zipfile
          from fastapi import FastAPI, UploadFile
          # middleware returns 413 on content-length > limit
          MAX_STATUS = 413
          async def f(file: UploadFile):
              with zipfile.ZipFile(file.file) as zf:
                  return zf.namelist()
"#,
        )
        .unwrap();

        let summary = test_yaml_paths(std::slice::from_ref(&yaml_path)).unwrap();
        assert_eq!(summary.rules_checked, 2);
        assert!(
            summary.failures.is_empty(),
            "unexpected inline test failures: {:#?}",
            summary.failures
        );

        let specs = RefasterYamlRule::load_specs_from_file(&yaml_path).unwrap();
        let py_rule = RefasterYamlRule::new(specs[0].clone());
        let src_hit = "def f(db, u, secret_val):\n    db.execute(\"INSERT INTO s VALUES (?, ?)\", (u, secret_val))\n";
        let src_safe = "def f(db, u, encrypted_secret):\n    db.execute(\"INSERT INTO s VALUES (?, ?)\", (u, encrypted_secret))\n";
        let matcher = riffty_adapter_ast_grep::AstGrepAdapter;
        let oracle = NoOpTypeOracle;
        for (src, expect_hits) in [(src_hit, 1usize), (src_safe, 0usize)] {
            let stored_root = StoredNode {
                id: NodeId(0),
                kind: NodeKind::Module,
                range: TextRange::new(0, src.len() as u32),
                parent: None,
                children: Vec::new(),
                meta: NodeMeta::None,
            };
            let root_node = CanonicalNode {
                id: NodeId(0),
                kind: NodeKind::Module,
                range: TextRange::new(0, src.len() as u32),
                parent: None,
                raw_text: src,
            };
            let tree =
                CanonicalSyntaxTree::new(FileId(1), src.to_string(), vec![stored_root], Vec::new());
            let view = AnalysisView {
                file_id: FileId(1),
                file_path: "app.py",
                tree: &tree,
                oracle: &oracle,
                pattern_matcher: Some(&matcher),
            };
            let diags = py_rule.evaluate(&root_node, &view);
            assert_eq!(diags.len(), expect_hits, "src={src}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lexical_strip_blocks_comment_and_dead_string_bypasses_across_languages() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("riffty_lexical_strip_{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("lexical_strip.yml");
        std::fs::write(
            &yaml_path,
            r#"pack: test-lexical-strip
rules:
  - id: TEST-LEX-PY-001
    language: python
    name: py-guard-level-strip
    severity: warning
    applicability: manual_only
    message: "Missing max_body_size enforcement"
    pattern: "FastAPI($$$ARGS)"
    guards:
      - kind: file_not_contains_regex
        strip_comments_and_strings: true
        regex: '\bmax_body_size\b'
    tests:
      must_match:
        - |
          from fastapi import FastAPI
          # max_body_size = 1024
          app = FastAPI()
        - |
          from fastapi import FastAPI
          DEAD = "max_body_size"
          app = FastAPI()
        - |
          from fastapi import FastAPI
          """
          max_body_size
          """
          app = FastAPI()
      must_not_match:
        - |
          from fastapi import FastAPI
          max_body_size = 10 * 1024 * 1024
          app = FastAPI()
  - id: TEST-LEX-PY-002
    language: python
    name: py-rule-level-lexical-strip-alias
    severity: warning
    applicability: manual_only
    lexical_strip: true
    message: "Missing max_body_size enforcement (rule-level)"
    pattern: "Starlette($$$ARGS)"
    guards:
      - kind: file_not_contains_regex
        regex: '\bmax_body_size\b'
    tests:
      must_match:
        - |
          from starlette.applications import Starlette
          # max_body_size
          DEAD = 'max_body_size'
          app = Starlette()
      must_not_match:
        - |
          from starlette.applications import Starlette
          max_body_size = 1024
          app = Starlette()
  - id: TEST-LEX-JSTS-001
    language: typescript
    name: jsts-strip-comments-and-template-literals
    severity: warning
    applicability: manual_only
    strip_comments_and_strings: true
    message: "Missing max_body_size enforcement in TS"
    pattern: "express()"
    guards:
      - kind: file_not_contains_regex
        regex: '\bmax_body_size\b'
    tests:
      must_match:
        - |
          // max_body_size
          /* max_body_size */
          const dead1 = "max_body_size";
          const dead2 = `template max_body_size`;
          const app = express();
      must_not_match:
        - |
          const max_body_size = 1024;
          const app = express();
  - id: TEST-LEX-JAVA-001
    language: java
    name: java-strip-comments-and-strings
    severity: warning
    applicability: manual_only
    strip_comments_and_strings: true
    message: "Missing max_body_size enforcement in Java"
    pattern: "$FILE.getBytes()"
    guards:
      - kind: file_not_contains_regex
        regex: '\bmax_body_size\b'
    tests:
      must_match:
        - |
          class Upload {
              // max_body_size
              /* max_body_size */
              String dead = "max_body_size";
              byte[] read(MultipartFile f) throws Exception { return f.getBytes(); }
          }
      must_not_match:
        - |
          class Upload {
              int max_body_size = 1024;
              byte[] read(MultipartFile f) throws Exception { return f.getBytes(); }
          }
"#,
        )
        .unwrap();

        // 1. Inline test runner (`riffty rules test`)
        let summary = test_yaml_paths(std::slice::from_ref(&yaml_path)).unwrap();
        assert_eq!(summary.rules_checked, 4);
        assert!(
            summary.failures.is_empty(),
            "unexpected inline lexical-strip test failures: {:#?}",
            summary.failures
        );

        // 2. Runtime `RulePlugin::evaluate` for Python, JS/TS, and Java
        let specs = RefasterYamlRule::load_specs_from_file(&yaml_path).unwrap();
        let py_rule = RefasterYamlRule::new(specs[0].clone());
        let matcher = riffty_adapter_ast_grep::AstGrepAdapter;
        let oracle = NoOpTypeOracle;
        for (src, expect_hits) in [
            (
                "from fastapi import FastAPI\n# max_body_size\napp = FastAPI()\n",
                1usize,
            ),
            (
                "from fastapi import FastAPI\nDEAD = \"max_body_size\"\napp = FastAPI()\n",
                1usize,
            ),
            (
                "from fastapi import FastAPI\nmax_body_size = 1024\napp = FastAPI()\n",
                0usize,
            ),
        ] {
            let stored_root = StoredNode {
                id: NodeId(0),
                kind: NodeKind::Module,
                range: TextRange::new(0, src.len() as u32),
                parent: None,
                children: Vec::new(),
                meta: NodeMeta::None,
            };
            let root_node = CanonicalNode {
                id: NodeId(0),
                kind: NodeKind::Module,
                range: TextRange::new(0, src.len() as u32),
                parent: None,
                raw_text: src,
            };
            let tree =
                CanonicalSyntaxTree::new(FileId(1), src.to_string(), vec![stored_root], Vec::new());
            let view = AnalysisView {
                file_id: FileId(1),
                file_path: "app.py",
                tree: &tree,
                oracle: &oracle,
                pattern_matcher: Some(&matcher),
            };
            let diags = py_rule.evaluate(&root_node, &view);
            assert_eq!(diags.len(), expect_hits, "src={src}");
        }

        let jsts_rule = RefasterYamlRule::new(specs[2].clone());
        let jsts_diags = evaluate_jsts_refaster_rules(
            FileId(2),
            Path::new("server.ts"),
            "server.ts",
            "// max_body_size\nconst s = `max_body_size`;\nconst app = express();\n",
            &[jsts_rule],
        );
        assert_eq!(jsts_diags.len(), 1);

        let java_rule = RefasterYamlRule::new(specs[3].clone());
        let java_diags = evaluate_java_refaster_rules(
            FileId(3),
            "Upload.java",
            "class Upload { /* max_body_size */ String s = \"max_body_size\"; byte[] r(MultipartFile f) { return f.getBytes(); } }",
            &[java_rule],
        );
        assert_eq!(java_diags.len(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multiline_replacement_preserves_python_block_indentation() {
        let yaml = r#"
rules:
  - id: PY-INDENT-TEST
    name: py-indent-test
    language: python
    severity: warning
    message: "Replace quadratic loop"
    pattern: |
      for chunk in $SRC:
          data += chunk
    replace: |
      chunks = []
      for chunk in $SRC:
          chunks.append(chunk)
      data = b"".join(chunks)
"#;
        let dir = std::env::temp_dir().join(format!(
            "riffty_indent_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("indent.yml");
        std::fs::write(&yaml_path, yaml).unwrap();

        let specs = RefasterYamlRule::load_specs_from_file(&yaml_path).unwrap();
        let rule = RefasterYamlRule::new(specs[0].clone());

        let src = "class Stream:\n    def read(self, items):\n        data = b\"\"\n        for chunk in items:\n            data += chunk\n        return data\n";
        let stored_root = StoredNode {
            id: NodeId(0),
            kind: NodeKind::Module,
            range: TextRange::new(0, src.len() as u32),
            parent: None,
            children: Vec::new(),
            meta: NodeMeta::None,
        };
        let root_node = CanonicalNode {
            id: NodeId(0),
            kind: NodeKind::Module,
            range: TextRange::new(0, src.len() as u32),
            parent: None,
            raw_text: src,
        };
        let tree = CanonicalSyntaxTree::new(FileId(1), src.to_string(), vec![stored_root], Vec::new());
        let matcher = riffty_adapter_ast_grep::AstGrepAdapter;
        let oracle = NoOpTypeOracle;
        let view = AnalysisView {
            file_id: FileId(1),
            file_path: "stream.py",
            tree: &tree,
            oracle: &oracle,
            pattern_matcher: Some(&matcher),
        };
        let diags = rule.evaluate(&root_node, &view);
        assert_eq!(diags.len(), 1);
        let fix = diags[0].fix.as_ref().expect("expected fix");
        let rep = &fix.edits[0].replacement;
        assert!(
            rep.contains("chunks = []\n        for chunk in items:\n            chunks.append(chunk)\n        data = b\"\".join(chunks)"),
            "expected 8-space preserved indentation, got:\n{rep}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn companion_edits_emit_coordinated_multispan_class_recipe() {
        let yaml = r#"
rules:
  - id: TS-MULTISPAN-DECODER
    name: ts-multispan-decoder
    language: jsts
    severity: warning
    message: "Refactor LineDecoder buffer field and decode() together"
    pattern: "this.buffer = concatBytes([this.buffer, $CHUNK]);"
    replace: "this.chunks.push($CHUNK);"
    companion_edits:
      - pattern: "buffer: Uint8Array;"
        replace: "chunks: Uint8Array[];"
"#;
        let dir = std::env::temp_dir().join(format!(
            "riffty_companion_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("multispan.yml");
        std::fs::write(&yaml_path, yaml).unwrap();

        let specs = RefasterYamlRule::load_specs_from_file(&yaml_path).unwrap();
        let rule = RefasterYamlRule::new(specs[0].clone());

        let src = "class LineDecoder {\n  buffer: Uint8Array;\n  decode(chunk: Uint8Array) {\n    this.buffer = concatBytes([this.buffer, chunk]);\n  }\n}\n";
        let diags = evaluate_jsts_refaster_rules(
            FileId(1),
            Path::new("decoder.ts"),
            "decoder.ts",
            src,
            &[rule],
        );
        assert_eq!(diags.len(), 1);
        let fix = diags[0].fix.as_ref().expect("expected multi-span fix");
        assert_eq!(fix.edits.len(), 2, "expected primary + companion edit");
        assert_eq!(fix.edits[0].replacement, "chunks: Uint8Array[];");
        assert_eq!(fix.edits[1].replacement, "this.chunks.push(chunk);");
        assert!(fix.edits[0].range.end <= fix.edits[1].range.start);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn companion_edits_support_metavariables_in_java_multispan_class_recipe() {
        let yaml = r#"
rules:
  - id: JAVA-MULTISPAN-SDF-TEST
    name: java-multispan-sdf-test
    language: java
    severity: error
    message: "Migrate UTC SimpleDateFormat field to DateTimeFormatter"
    pattern: 'this.dateFormat.setTimeZone(TimeZone.getTimeZone("UTC"));'
    replace: '// UTC zone applied via immutable DateTimeFormatter'
    companion_edits:
      - pattern: "private final SimpleDateFormat dateFormat;"
        replace: "private final java.time.format.DateTimeFormatter dateFormat;"
      - pattern: "new SimpleDateFormat($FMT)"
        replace: "java.time.format.DateTimeFormatter.ofPattern($FMT).withZone(java.time.ZoneOffset.UTC)"
      - pattern: "this.dateFormat.format($DATE)"
        replace: "this.dateFormat.format($DATE.toInstant())"
"#;
        let dir = std::env::temp_dir().join(format!(
            "riffty_companion_java_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("multispan_java.yml");
        std::fs::write(&yaml_path, yaml).unwrap();

        let specs = RefasterYamlRule::load_specs_from_file(&yaml_path).unwrap();
        let rule = RefasterYamlRule::new(specs[0].clone());

        let src = r#"class Converter {
  private final SimpleDateFormat dateFormat;
  public Converter() {
    this.dateFormat = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'");
    this.dateFormat.setTimeZone(TimeZone.getTimeZone("UTC"));
  }
  String fmt(Date d) {
    return this.dateFormat.format(d);
  }
}
"#;
        let diags = evaluate_java_refaster_rules(FileId(1), "Converter.java", src, &[rule]);
        assert_eq!(diags.len(), 1);
        let fix = diags[0].fix.as_ref().expect("expected 4-span fix");
        assert_eq!(fix.edits.len(), 4, "expected primary + 3 companion edits: {:?}", fix.edits);
        assert_eq!(
            fix.edits[0].replacement,
            "private final java.time.format.DateTimeFormatter dateFormat;"
        );
        assert_eq!(
            fix.edits[1].replacement,
            "java.time.format.DateTimeFormatter.ofPattern(\"yyyy-MM-dd'T'HH:mm:ss'Z'\").withZone(java.time.ZoneOffset.UTC)"
        );
        assert_eq!(
            fix.edits[2].replacement,
            "// UTC zone applied via immutable DateTimeFormatter"
        );
        assert_eq!(fix.edits[3].replacement, "this.dateFormat.format(d.toInstant())");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
