use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use riffty_adapter_ast_grep::{
    AstGrepAdapter, AstGrepCSharpAdapter, AstGrepCppAdapter, AstGrepGoAdapter, AstGrepJavaAdapter,
    AstGrepJsTsAdapter, AstGrepRustAdapter, AstGrepZigAdapter,
};
use riffty_core::{Language, PatternMatcherPort, RulePlugin};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    RefasterRuleSpec, RefasterYamlRule, YamlApplicability, YamlSeverity, passes_syntactic_guards,
    validate_yaml_paths,
};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PackRequires {
    #[serde(default)]
    pub maven: Vec<String>,
    #[serde(default)]
    pub npm: Vec<String>,
    #[serde(default)]
    pub pypi: Vec<String>,
    #[serde(default)]
    pub cargo: Vec<String>,
}

impl PackRequires {
    pub fn is_empty(&self) -> bool {
        self.maven.is_empty()
            && self.npm.is_empty()
            && self.pypi.is_empty()
            && self.cargo.is_empty()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct InlineFixCase {
    pub input: String,
    pub expected: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct InlineRuleTests {
    #[serde(default)]
    pub must_match: Vec<String>,
    #[serde(default)]
    pub must_fix: Vec<InlineFixCase>,
    #[serde(default)]
    pub must_not_match: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestFailure {
    pub rule_id: String,
    pub case_kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleTestSummary {
    pub rules_checked: usize,
    pub inline_cases_executed: usize,
    pub failures: Vec<RuleTestFailure>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    pub maven_deps: BTreeSet<String>,
    pub npm_deps: BTreeSet<String>,
    pub pypi_deps: BTreeSet<String>,
    pub cargo_deps: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledDbSummary {
    pub packs: usize,
    pub rules: usize,
    pub dependency_predicates: usize,
    pub db_sha256: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteQueryResult {
    pub matched_packs: Vec<String>,
    pub total_packs_in_db: usize,
    pub total_rules_in_db: usize,
    pub activated_rules: Vec<RefasterRuleSpec>,
    pub elapsed_us: u128,
    pub manifest: WorkspaceManifest,
}

#[derive(Debug, Clone, Deserialize)]
struct PackMetaEnvelope {
    #[serde(default)]
    pack: Option<String>,
    #[serde(default)]
    requires: PackRequires,
}

/// Scaffolds a DX-friendly Refaster YAML rule pack with inline `tests:` (`must_match`, `must_fix`, `must_not_match`).
pub fn scaffold_rule_yaml(slug: &str, language: Language) -> String {
    let clean_slug = slug
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    let rule_id = format!(
        "CUSTOM-{}-001",
        clean_slug.replace('-', "_").to_ascii_uppercase()
    );
    match language {
        Language::Java => format!(
            r#"pack: {clean_slug}
requires:
  maven:
    - "*"

rules:
  - id: {rule_id}
    language: java
    name: {clean_slug}
    severity: warning
    applicability: manual_only
    intent: performance
    effect: memory
    confidence: high
    tags:
      - allocation
      - jackson
    cwe: CWE-400
    finops_impact: allocation
    message: "Describe why this pattern is unsafe or costly."
    pattern: 'new ObjectMapper()'
    replace: 'new ObjectMapper()'
    fix_title: "Refactor per-call allocation into a shared/injected instance"
    tests:
      must_match:
        - 'class Demo {{ void run() {{ var m = new ObjectMapper(); }} }}'
      must_not_match:
        - 'class Demo {{ void run(ObjectMapper m) {{ m.toString(); }} }}'
"#
        ),
        Language::Python => format!(
            r#"pack: {clean_slug}
requires:
  pypi:
    - "*"

rules:
  - id: {rule_id}
    language: python
    name: {clean_slug}
    severity: warning
    applicability: safe
    intent: migration
    effect: compatibility
    confidence: high
    tags:
      - datetime
      - deprecation
    message: "Prefer timezone-aware UTC datetime over deprecated utcnow()."
    pattern: 'datetime.utcnow()'
    replace: 'datetime.now(timezone.utc)'
    fix_title: "Replace datetime.utcnow() with datetime.now(timezone.utc)"
    tests:
      must_match:
        - 'ts = datetime.utcnow()'
      must_fix:
        - input: 'ts = datetime.utcnow()'
          expected: 'ts = datetime.now(timezone.utc)'
      must_not_match:
        - 'ts = datetime.now(timezone.utc)'
"#
        ),
        Language::JsTs => format!(
            r#"pack: {clean_slug}
requires:
  npm:
    - "*"

rules:
  - id: {rule_id}
    language: jsts
    name: {clean_slug}
    severity: warning
    applicability: safe
    intent: performance
    effect: cpu
    confidence: medium
    tags:
      - cloning
      - json
    message: "Avoid JSON.parse(JSON.stringify($OBJ)); prefer structuredClone($OBJ) when semantic equivalence holds."
    pattern: 'JSON.parse(JSON.stringify($OBJ))'
    replace: 'structuredClone($OBJ)'
    fix_title: "Replace JSON deep-clone with structuredClone"
    tests:
      must_match:
        - 'const copy = JSON.parse(JSON.stringify(payload));'
      must_fix:
        - input: 'const copy = JSON.parse(JSON.stringify(payload));'
          expected: 'const copy = structuredClone(payload);'
      must_not_match:
        - 'const copy = structuredClone(payload);'
"#
        ),
        Language::Rust => format!(
            r#"pack: {clean_slug}
requires:
  cargo:
    - "*"

rules:
  - id: {rule_id}
    language: rust
    name: {clean_slug}
    severity: warning
    applicability: safe
    intent: security
    effect: injection
    confidence: high
    tags:
      - tempdir
      - filesystem
    message: "Avoid predictable std::env::temp_dir().join(...) paths; use tempfile::tempdir()."
    pattern: 'std::env::temp_dir().join($NAME)'
    replace: 'tempfile::tempdir()'
    fix_title: "Use tempfile::tempdir()"
    tests:
      must_match:
        - 'let d = std::env::temp_dir().join("app-tmp");'
      must_fix:
        - input: 'let d = std::env::temp_dir().join("app-tmp");'
          expected: 'let d = tempfile::tempdir();'
      must_not_match:
        - 'let d = tempfile::tempdir();'
"#
        ),
        Language::Go => format!(
            r#"pack: {clean_slug}
requires:
  go:
    - "*"

rules:
  - id: {rule_id}
    language: go
    name: {clean_slug}
    severity: error
    applicability: safe
    intent: security
    effect: authz
    confidence: high
    tags:
      - tls
      - security
    message: "Never set InsecureSkipVerify: true in TLS configuration (CWE-295)."
    pattern: 'InsecureSkipVerify: true'
    replace: 'InsecureSkipVerify: false'
    fix_title: "Enable TLS certificate verification"
    tests:
      must_match:
        - 'cfg := &tls.Config{{InsecureSkipVerify: true}}'
      must_fix:
        - input: 'cfg := &tls.Config{{InsecureSkipVerify: true}}'
          expected: 'cfg := &tls.Config{{InsecureSkipVerify: false}}'
      must_not_match:
        - 'cfg := &tls.Config{{InsecureSkipVerify: false}}'
"#
        ),
        Language::CSharp => format!(
            r#"pack: {clean_slug}
rules:
  - id: {rule_id}
    language: csharp
    name: {clean_slug}
    severity: error
    applicability: safe
    intent: security
    effect: correctness
    confidence: high
    tags:
      - crypto
      - hash
    message: "Avoid weak MD5 hashing; use SHA256.Create()."
    pattern: 'MD5.Create()'
    replace: 'SHA256.Create()'
    fix_title: "Use SHA256.Create()"
    tests:
      must_match:
        - 'var h = MD5.Create();'
      must_fix:
        - input: 'var h = MD5.Create();'
          expected: 'var h = SHA256.Create();'
      must_not_match:
        - 'var h = SHA256.Create();'
"#
        ),
        Language::Zig => format!(
            r#"pack: {clean_slug}
rules:
  - id: {rule_id}
    language: zig
    name: {clean_slug}
    severity: error
    applicability: safe
    intent: security
    effect: correctness
    confidence: high
    tags:
      - safety
      - zig
    message: "Never disable Zig runtime safety checks in production code."
    pattern: '@setRuntimeSafety(false)'
    replace: '@setRuntimeSafety(true)'
    fix_title: "Re-enable Zig runtime safety"
    tests:
      must_match:
        - 'fn f() void {{ @setRuntimeSafety(false); }}'
      must_fix:
        - input: 'fn f() void {{ @setRuntimeSafety(false); }}'
          expected: 'fn f() void {{ @setRuntimeSafety(true); }}'
      must_not_match:
        - 'fn f() void {{ @setRuntimeSafety(true); }}'
"#
        ),
        Language::Cpp => format!(
            r#"pack: {clean_slug}
rules:
  - id: {rule_id}
    language: cpp
    name: {clean_slug}
    severity: error
    applicability: safe
    intent: security
    effect: correctness
    confidence: high
    tags:
      - crypto
      - hash
    message: "Avoid weak EVP_md5() digest; use EVP_sha256() (CWE-327)."
    pattern: 'EVP_md5()'
    replace: 'EVP_sha256()'
    fix_title: "Replace EVP_md5() with EVP_sha256()"
    tests:
      must_match:
        - 'const EVP_MD* md = EVP_md5();'
      must_fix:
        - input: 'const EVP_MD* md = EVP_md5();'
          expected: 'const EVP_MD* md = EVP_sha256();'
      must_not_match:
        - 'const EVP_MD* md = EVP_sha256();'
"#
        ),
    }
}

/// Detects Maven (`pom.xml`), npm (`package.json`), and PyPI (`pyproject.toml`) dependencies
/// in a workspace root (and immediate 1-level sub-modules if present) in milliseconds.
pub fn detect_workspace_dependencies(workspace_root: &Path) -> WorkspaceManifest {
    let mut manifest = WorkspaceManifest::default();
    let mut candidate_dirs = vec![workspace_root.to_path_buf()];
    if let Ok(entries) = fs::read_dir(workspace_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir()
                && !matches!(
                    path.file_name().and_then(|n| n.to_str()),
                    Some(".git" | "target" | "node_modules" | ".venv" | "dist" | "build")
                )
            {
                candidate_dirs.push(path);
            }
        }
    }

    for dir in candidate_dirs {
        let pom = dir.join("pom.xml");
        if pom.is_file()
            && let Ok(content) = fs::read_to_string(&pom)
        {
            parse_maven_pom_deps(&content, &mut manifest.maven_deps);
        }
        let pkg = dir.join("package.json");
        if pkg.is_file()
            && let Ok(content) = fs::read_to_string(&pkg)
        {
            parse_package_json_deps(&content, &mut manifest.npm_deps);
        }
        let pyproj = dir.join("pyproject.toml");
        if pyproj.is_file()
            && let Ok(content) = fs::read_to_string(&pyproj)
        {
            parse_pyproject_deps(&content, &mut manifest.pypi_deps);
        }
        let cargo_toml = dir.join("Cargo.toml");
        if cargo_toml.is_file()
            && let Ok(content) = fs::read_to_string(&cargo_toml)
        {
            parse_cargo_toml_deps(&content, &mut manifest.cargo_deps);
        }
    }

    manifest
}

fn parse_cargo_toml_deps(toml_src: &str, out: &mut BTreeSet<String>) {
    let mut in_deps = false;
    for raw_line in toml_src.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line.trim_matches(|c| c == '[' || c == ']').trim();
            in_deps = matches!(
                section,
                "dependencies"
                    | "dev-dependencies"
                    | "build-dependencies"
                    | "workspace.dependencies"
            ) || section.ends_with(".dependencies");
            continue;
        }
        if in_deps && let Some((key, _)) = line.split_once('=') {
            let dep = key.trim().trim_matches('"').trim_matches('\'');
            if !dep.is_empty() {
                out.insert(dep.to_ascii_lowercase());
            }
        }
    }
}

fn parse_maven_pom_deps(xml: &str, out: &mut BTreeSet<String>) {
    for tag in ["dependency", "parent"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let mut rest = xml;
        while let Some(start) = rest.find(&open) {
            let after_open = &rest[start + open.len()..];
            let Some(end) = after_open.find(&close) else {
                break;
            };
            let block = &after_open[..end];
            if let (Some(g), Some(a)) = (
                extract_xml_tag(block, "groupId"),
                extract_xml_tag(block, "artifactId"),
            ) && !g.is_empty()
                && !a.is_empty()
            {
                out.insert(format!("{g}:{a}"));
            }
            rest = &after_open[end + close.len()..];
        }
    }
}

fn extract_xml_tag(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)?;
    Some(block[start..start + end].trim().to_string())
}

fn parse_package_json_deps(json_str: &str, out: &mut BTreeSet<String>) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) else {
        return;
    };
    for key in ["dependencies", "devDependencies", "peerDependencies"] {
        if let Some(obj) = val.get(key).and_then(|v| v.as_object()) {
            for dep in obj.keys() {
                out.insert(dep.trim().to_string());
            }
        }
    }
}

fn parse_pyproject_deps(toml_str: &str, out: &mut BTreeSet<String>) {
    let Ok(val) = toml::from_str::<toml::Value>(toml_str) else {
        return;
    };
    if let Some(arr) = val
        .get("project")
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                let name = normalize_dep_name(s);
                if !name.is_empty() {
                    out.insert(name);
                }
            }
        }
    }
    if let Some(tbl) = val
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_table())
    {
        for k in tbl.keys() {
            if k != "python" {
                out.insert(k.to_ascii_lowercase());
            }
        }
    }
}

fn normalize_dep_name(spec: &str) -> String {
    let base = spec
        .split(['>', '<', '=', '!', '~', ';', '[', ' '])
        .next()
        .unwrap_or("")
        .trim();
    base.to_ascii_lowercase()
}

fn collect_yaml_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for path in paths {
        if path.is_file() {
            files.push(path.clone());
        } else if path.is_dir() {
            collect_yaml_dir(path, &mut files)?;
        } else {
            return Err(format!("rules path does not exist: {}", path.display()));
        }
    }
    files.sort();
    Ok(files)
}

fn collect_yaml_dir(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed to read rules directory `{}`: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_yaml_dir(&p, out)?;
        } else if matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
            out.push(p);
        }
    }
    Ok(())
}

fn match_pattern_for_lang(
    lang: Language,
    source: &str,
    pattern: &str,
) -> Vec<riffty_core::PatternMatch> {
    match lang {
        Language::Python => AstGrepAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::Java => AstGrepJavaAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::JsTs => AstGrepJsTsAdapter::for_path(Path::new("sample.ts"))
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::Rust => AstGrepRustAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::Go => AstGrepGoAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::CSharp => AstGrepCSharpAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::Zig => AstGrepZigAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
        Language::Cpp => AstGrepCppAdapter
            .find_matches(source, pattern)
            .unwrap_or_default(),
    }
}

fn match_spec_for_lang(spec: &RefasterRuleSpec, source: &str) -> Vec<riffty_core::PatternMatch> {
    match_pattern_for_lang(spec.language, source, &spec.pattern)
        .into_iter()
        .filter(|m| passes_syntactic_guards(spec, m, source))
        .collect()
}

fn render_template_with_captures(
    template: &str,
    captures: &std::collections::HashMap<String, riffty_core::CapturedMetavar>,
    source: &str,
) -> String {
    let mut rendered = template.to_string();
    // Substitute longest metavars first to avoid prefix collision
    let mut entries: Vec<_> = captures.iter().collect();
    entries.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    for (name, cap) in entries {
        let cap_text = &source[cap.range.start.0 as usize..cap.range.end.0 as usize];
        let placeholder = if cap.is_variadic {
            format!("$$${name}")
        } else {
            format!("${name}")
        };
        rendered = rendered.replace(&placeholder, cap_text);
    }
    rendered
}

fn apply_spec_once(spec: &RefasterRuleSpec, source: &str) -> (usize, String) {
    let matches = match_spec_for_lang(spec, source);
    let count = matches.len();
    let Some(ref template) = spec.replace else {
        return (count, source.to_string());
    };
    if matches.is_empty() {
        return (0, source.to_string());
    }
    // Collect non-overlapping primary replacements
    let mut sorted = matches;
    sorted.sort_by_key(|m| m.range.start.0);
    let mut edits: Vec<(riffty_core::TextRange, String)> = Vec::new();
    let mut primary_non_overlapping = Vec::new();
    let mut last_end = 0u32;
    for m in sorted {
        if m.range.start.0 >= last_end {
            last_end = m.range.end.0;
            let rendered = render_template_with_captures(template, &m.captures, source);
            edits.push((m.range, rendered));
            primary_non_overlapping.push(m);
        }
    }

    // Multi-Span Class Recipes: also apply non-overlapping companion_edits in `riffty rules test`
    if !spec.companion_edits.is_empty() {
        for m in &primary_non_overlapping {
            for comp in &spec.companion_edits {
                let mut comp_matches = match_pattern_for_lang(spec.language, source, &comp.pattern);
                if comp_matches.is_empty()
                    && !comp.pattern.contains('$')
                    && !comp.pattern.is_empty()
                {
                    let mut search_from = 0usize;
                    while let Some(rel) = source[search_from..].find(&comp.pattern) {
                        let start = search_from + rel;
                        let end = start + comp.pattern.len();
                        comp_matches.push(riffty_core::PatternMatch {
                            range: riffty_core::TextRange::new(start as u32, end as u32),
                            captures: std::collections::HashMap::new(),
                        });
                        search_from = end;
                    }
                }
                for cm in comp_matches {
                    let overlaps = edits
                        .iter()
                        .any(|(r, _)| cm.range.start < r.end && r.start < cm.range.end);
                    if overlaps {
                        continue;
                    }
                    let mut merged = m.captures.clone();
                    for (k, v) in cm.captures {
                        merged.insert(k, v);
                    }
                    let rendered = render_template_with_captures(&comp.replace, &merged, source);
                    edits.push((cm.range, rendered));
                }
            }
        }
    }

    // Apply all edits from right to left
    edits.sort_by_key(|(r, _)| (r.start.0, r.end.0));
    let mut out = source.to_string();
    for (range, rendered) in edits.into_iter().rev() {
        out.replace_range(range.start.0 as usize..range.end.0 as usize, &rendered);
    }
    (count, out)
}

/// Validates YAML paths for conflicts/duplicates AND runs every rule's inline `tests:`
/// (`must_match`, `must_fix`, `must_not_match`, and 2nd-run idempotency).
pub fn test_yaml_paths(paths: &[PathBuf]) -> Result<RuleTestSummary, String> {
    let (rules_checked, validation_issues) = validate_yaml_paths(paths)?;
    let mut failures = Vec::new();
    for issue in validation_issues {
        failures.push(RuleTestFailure {
            rule_id: issue.rule_id,
            case_kind: format!("validation:{:?}", issue.kind),
            detail: issue.detail,
        });
    }

    let files = collect_yaml_files(paths)?;
    let mut inline_cases_executed = 0usize;

    for file in &files {
        let specs = RefasterYamlRule::load_specs_from_file(file)?;
        for spec in &specs {
            for sample in &spec.tests.must_match {
                inline_cases_executed += 1;
                let hits = match_spec_for_lang(spec, sample);
                if hits.is_empty() {
                    failures.push(RuleTestFailure {
                        rule_id: spec.id.clone(),
                        case_kind: "must_match".to_string(),
                        detail: format!(
                            "pattern `{}` did not match sample `{}`",
                            spec.pattern, sample
                        ),
                    });
                }
            }
            for sample in &spec.tests.must_not_match {
                inline_cases_executed += 1;
                let hits = match_spec_for_lang(spec, sample);
                if !hits.is_empty() {
                    failures.push(RuleTestFailure {
                        rule_id: spec.id.clone(),
                        case_kind: "must_not_match".to_string(),
                        detail: format!(
                            "pattern `{}` unexpectedly matched negative sample `{}` ({} hit(s))",
                            spec.pattern,
                            sample,
                            hits.len()
                        ),
                    });
                }
            }
            for fix_case in &spec.tests.must_fix {
                inline_cases_executed += 1;
                let (pass1_hits, pass1_out) = apply_spec_once(spec, &fix_case.input);
                if pass1_hits == 0 {
                    failures.push(RuleTestFailure {
                        rule_id: spec.id.clone(),
                        case_kind: "must_fix".to_string(),
                        detail: format!(
                            "pattern `{}` did not match input `{}`",
                            spec.pattern, fix_case.input
                        ),
                    });
                    continue;
                }
                if pass1_out != fix_case.expected {
                    failures.push(RuleTestFailure {
                        rule_id: spec.id.clone(),
                        case_kind: "must_fix".to_string(),
                        detail: format!("expected `{}`, got `{}`", fix_case.expected, pass1_out),
                    });
                    continue;
                }
                // 2nd-run idempotency gate: fix(fix(x)) == fix(x)
                let (_pass2_hits, pass2_out) = apply_spec_once(spec, &pass1_out);
                if pass2_out != pass1_out {
                    failures.push(RuleTestFailure {
                        rule_id: spec.id.clone(),
                        case_kind: "idempotency".to_string(),
                        detail: format!(
                            "rule is not idempotent: pass1=`{}`, pass2=`{}`",
                            pass1_out, pass2_out
                        ),
                    });
                }
            }
        }
    }

    Ok(RuleTestSummary {
        rules_checked,
        inline_cases_executed,
        failures,
    })
}

/// Validates, tests, and compiles Refaster YAML rule packs into an indexed SQLite database.
pub fn compile_yaml_to_sqlite(
    paths: &[PathBuf],
    out_db: &Path,
) -> Result<CompiledDbSummary, String> {
    let test_summary = test_yaml_paths(paths)?;
    if !test_summary.failures.is_empty() {
        let first = &test_summary.failures[0];
        return Err(format!(
            "refusing to compile SQLite rule DB: {} validation/test failure(s) (first: [{}] {}: {})",
            test_summary.failures.len(),
            first.case_kind,
            first.rule_id,
            first.detail
        ));
    }

    if let Some(parent) = out_db.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create dir: {e}"))?;
    }
    if out_db.exists() {
        fs::remove_file(out_db).map_err(|e| format!("failed to replace existing DB: {e}"))?;
    }

    let conn = Connection::open(out_db)
        .map_err(|e| format!("failed to create SQLite DB `{}`: {e}", out_db.display()))?;

    conn.execute_batch(
        r#"
        PRAGMA journal_mode = OFF;
        PRAGMA synchronous = OFF;
        CREATE TABLE rule_packs (
            pack_id        TEXT PRIMARY KEY,
            language       TEXT NOT NULL,
            source_file    TEXT NOT NULL
        );
        CREATE TABLE pack_dependencies (
            pack_id        TEXT NOT NULL REFERENCES rule_packs(pack_id),
            ecosystem      TEXT NOT NULL,
            package_name   TEXT NOT NULL
        );
        CREATE TABLE rules (
            rule_id        TEXT PRIMARY KEY,
            pack_id        TEXT NOT NULL REFERENCES rule_packs(pack_id),
            language       TEXT NOT NULL,
            severity       TEXT NOT NULL,
            applicability  TEXT NOT NULL,
            intent         TEXT,
            effect         TEXT,
            confidence     TEXT,
            cwe_id         TEXT,
            finops_impact  TEXT,
            priority       INTEGER NOT NULL,
            conflict_group TEXT,
            pattern        TEXT NOT NULL,
            spec_json      TEXT NOT NULL
        );
        CREATE TABLE rule_tags (
            rule_id        TEXT NOT NULL REFERENCES rules(rule_id),
            tag            TEXT NOT NULL,
            PRIMARY KEY (rule_id, tag)
        );
        CREATE INDEX idx_pack_deps ON pack_dependencies(ecosystem, package_name);
        CREATE INDEX idx_rules_pack ON rules(pack_id, language);
        CREATE INDEX idx_rules_facets ON rules(language, intent, effect, confidence, applicability, severity);
        CREATE INDEX idx_rule_tags_tag ON rule_tags(tag, rule_id);
        "#,
    )
    .map_err(|e| format!("failed to initialize SQLite schema: {e}"))?;

    let files = collect_yaml_files(paths)?;
    let mut pack_count = 0usize;
    let mut rule_count = 0usize;
    let mut dep_count = 0usize;

    for file in &files {
        let raw_yaml = fs::read_to_string(file)
            .map_err(|e| format!("failed to read `{}`: {e}", file.display()))?;
        let meta =
            serde_yaml_ng::from_str::<PackMetaEnvelope>(&raw_yaml).unwrap_or(PackMetaEnvelope {
                pack: None,
                requires: PackRequires::default(),
            });
        let specs = RefasterYamlRule::load_specs_from_file(file)?;
        if specs.is_empty() {
            continue;
        }
        let pack_id = meta.pack.unwrap_or_else(|| {
            file.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("unnamed-pack")
                .to_string()
        });
        let primary_lang = lang_str(specs[0].language);
        let source_name = file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown.yml");

        conn.execute(
            "INSERT OR REPLACE INTO rule_packs (pack_id, language, source_file) VALUES (?1, ?2, ?3)",
            params![pack_id, primary_lang, source_name],
        )
        .map_err(|e| format!("SQLite insert pack `{pack_id}` failed: {e}"))?;
        pack_count += 1;

        for dep in &meta.requires.maven {
            let pkg = dep.split_whitespace().next().unwrap_or(dep).trim();
            conn.execute(
                "INSERT INTO pack_dependencies (pack_id, ecosystem, package_name) VALUES (?1, 'maven', ?2)",
                params![pack_id, pkg],
            )
            .map_err(|e| format!("SQLite insert maven dep failed: {e}"))?;
            dep_count += 1;
        }
        for dep in &meta.requires.npm {
            let pkg = dep.split_whitespace().next().unwrap_or(dep).trim();
            conn.execute(
                "INSERT INTO pack_dependencies (pack_id, ecosystem, package_name) VALUES (?1, 'npm', ?2)",
                params![pack_id, pkg],
            )
            .map_err(|e| format!("SQLite insert npm dep failed: {e}"))?;
            dep_count += 1;
        }
        for dep in &meta.requires.pypi {
            let pkg = dep.split_whitespace().next().unwrap_or(dep).trim();
            conn.execute(
                "INSERT INTO pack_dependencies (pack_id, ecosystem, package_name) VALUES (?1, 'pypi', ?2)",
                params![pack_id, pkg.to_ascii_lowercase()],
            )
            .map_err(|e| format!("SQLite insert pypi dep failed: {e}"))?;
            dep_count += 1;
        }
        for dep in &meta.requires.cargo {
            let pkg = dep.split_whitespace().next().unwrap_or(dep).trim();
            conn.execute(
                "INSERT INTO pack_dependencies (pack_id, ecosystem, package_name) VALUES (?1, 'cargo', ?2)",
                params![pack_id, pkg.to_ascii_lowercase()],
            )
            .map_err(|e| format!("SQLite insert cargo dep failed: {e}"))?;
            dep_count += 1;
        }

        for spec in &specs {
            let spec_json = serde_json::to_string(spec)
                .map_err(|e| format!("failed to serialize spec `{}`: {e}", spec.id))?;
            conn.execute(
                "INSERT INTO rules (rule_id, pack_id, language, severity, applicability, intent, effect, confidence, cwe_id, finops_impact, priority, conflict_group, pattern, spec_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    spec.id,
                    pack_id,
                    lang_str(spec.language),
                    sev_str(spec.severity),
                    app_str(spec.applicability),
                    spec.intent.map(|v| v.as_str()),
                    spec.effect.map(|v| v.as_str()),
                    spec.confidence.map(|v| v.as_str()),
                    spec.cwe,
                    spec.finops_impact,
                    spec.priority,
                    spec.conflict_group,
                    spec.pattern,
                    spec_json,
                ],
            )
            .map_err(|e| format!("SQLite insert rule `{}` failed: {e}", spec.id))?;
            for tag in &spec.tags {
                let norm_tag = tag.trim().to_ascii_lowercase();
                if !norm_tag.is_empty() {
                    conn.execute(
                        "INSERT OR IGNORE INTO rule_tags (rule_id, tag) VALUES (?1, ?2)",
                        params![spec.id, norm_tag],
                    )
                    .map_err(|e| {
                        format!(
                            "SQLite insert tag `{norm_tag}` for rule `{}` failed: {e}",
                            spec.id
                        )
                    })?;
                }
            }
            rule_count += 1;
        }
    }

    drop(conn);
    let bytes = fs::read(out_db).map_err(|e| format!("failed to read compiled DB: {e}"))?;
    let digest: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    Ok(CompiledDbSummary {
        packs: pack_count,
        rules: rule_count,
        dependency_predicates: dep_count,
        db_sha256: digest,
        output_path: out_db.to_path_buf(),
    })
}

/// Composable facet filter for querying rules directly from a compiled SQLite rule DB.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleFacetFilter {
    pub language: Option<String>,
    pub intent: Option<String>,
    pub effect: Option<String>,
    pub confidence: Option<String>,
    pub severity: Option<String>,
    pub applicability: Option<String>,
    pub cwe: Option<String>,
    pub tags: Vec<String>,
}

impl RuleFacetFilter {
    pub fn is_empty(&self) -> bool {
        self.language.is_none()
            && self.intent.is_none()
            && self.effect.is_none()
            && self.confidence.is_none()
            && self.severity.is_none()
            && self.applicability.is_none()
            && self.cwe.is_none()
            && self.tags.is_empty()
    }
}

/// Queries a compiled SQLite rule DB by any combination of indexed rule attributes and tags.
pub fn query_sqlite_rules_by_facets(
    db_path: &Path,
    filter: &RuleFacetFilter,
) -> Result<Vec<RefasterRuleSpec>, String> {
    let conn = Connection::open(db_path)
        .map_err(|e| format!("failed to open SQLite rule DB `{}`: {e}", db_path.display()))?;

    let mut sql = String::from("SELECT r.spec_json FROM rules r WHERE 1=1");
    let mut bind_values: Vec<String> = Vec::new();

    let mut push_eq = |col: &str, val: &Option<String>| {
        if let Some(v) = val {
            let norm = v.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                bind_values.push(norm);
                sql.push_str(&format!(" AND LOWER(r.{col}) = ?{}", bind_values.len()));
            }
        }
    };

    push_eq("language", &filter.language);
    push_eq("intent", &filter.intent);
    push_eq("effect", &filter.effect);
    push_eq("confidence", &filter.confidence);
    push_eq("severity", &filter.severity);
    push_eq("applicability", &filter.applicability);
    push_eq("cwe_id", &filter.cwe);

    for tag in &filter.tags {
        let norm = tag.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            bind_values.push(norm);
            sql.push_str(&format!(
                " AND EXISTS (SELECT 1 FROM rule_tags t WHERE t.rule_id = r.rule_id AND t.tag = ?{})",
                bind_values.len()
            ));
        }
    }

    sql.push_str(" ORDER BY r.priority DESC, r.rule_id ASC");

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("SQLite prepare facet query failed: {e}"))?;
    let rows = stmt
        .query_map(rusqlite::params_from_iter(bind_values.iter()), |r| {
            r.get::<_, String>(0)
        })
        .map_err(|e| format!("SQLite facet query failed: {e}"))?;

    let mut matched = Vec::new();
    for row in rows {
        let json = row.map_err(|e| format!("SQLite row decode failed: {e}"))?;
        let spec: RefasterRuleSpec = serde_json::from_str(&json)
            .map_err(|e| format!("corrupt rule spec JSON in SQLite DB: {e}"))?;
        matched.push(spec);
    }
    Ok(matched)
}

/// Queries a compiled SQLite rule DB for all rule packs matching the workspace's
/// `pom.xml`, `package.json`, and `pyproject.toml` dependencies.
pub fn query_sqlite_for_workspace(
    db_path: &Path,
    workspace_root: &Path,
) -> Result<SqliteQueryResult, String> {
    let manifest = detect_workspace_dependencies(workspace_root);
    let t0 = Instant::now();

    let conn = Connection::open(db_path)
        .map_err(|e| format!("failed to open SQLite rule DB `{}`: {e}", db_path.display()))?;

    let total_packs_in_db: usize = conn
        .query_row("SELECT COUNT(*) FROM rule_packs", [], |r| r.get(0))
        .map_err(|e| format!("SQLite query failed: {e}"))?;
    let total_rules_in_db: usize = conn
        .query_row("SELECT COUNT(*) FROM rules", [], |r| r.get(0))
        .map_err(|e| format!("SQLite query failed: {e}"))?;

    // Load all pack dependencies into a compact map
    let mut pack_deps: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare("SELECT pack_id, language FROM rule_packs ORDER BY pack_id")
            .map_err(|e| format!("SQLite prepare failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(|e| format!("SQLite query packs failed: {e}"))?;
        for row in rows.flatten() {
            pack_deps.entry(row.0).or_default();
        }
    }
    {
        let mut stmt = conn
            .prepare("SELECT pack_id, ecosystem, package_name FROM pack_dependencies")
            .map_err(|e| format!("SQLite prepare deps failed: {e}"))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(|e| format!("SQLite query deps failed: {e}"))?;
        for row in rows.flatten() {
            pack_deps.entry(row.0).or_default().push((row.1, row.2));
        }
    }

    let mut matched_packs = Vec::new();
    for (pack_id, deps) in &pack_deps {
        if deps.is_empty() {
            // Unrestricted pack -> always active
            matched_packs.push(pack_id.clone());
            continue;
        }
        let matches = deps.iter().any(|(eco, pkg)| match eco.as_str() {
            "maven" => {
                if pkg == "*" {
                    !manifest.maven_deps.is_empty()
                } else {
                    manifest.maven_deps.iter().any(|d| dep_matches(d, pkg))
                }
            }
            "npm" => {
                if pkg == "*" {
                    !manifest.npm_deps.is_empty()
                } else {
                    manifest.npm_deps.iter().any(|d| dep_matches(d, pkg))
                }
            }
            "pypi" => {
                if pkg == "*" {
                    !manifest.pypi_deps.is_empty()
                } else {
                    manifest.pypi_deps.iter().any(|d| dep_matches(d, pkg))
                }
            }
            "cargo" => {
                if pkg == "*" {
                    !manifest.cargo_deps.is_empty()
                } else {
                    manifest.cargo_deps.iter().any(|d| dep_matches(d, pkg))
                }
            }
            _ => false,
        });
        if matches {
            matched_packs.push(pack_id.clone());
        }
    }

    let mut activated_rules = Vec::new();
    if !matched_packs.is_empty() {
        let mut stmt = conn
            .prepare("SELECT spec_json FROM rules WHERE pack_id = ?1 ORDER BY priority DESC, rule_id ASC")
            .map_err(|e| format!("SQLite prepare rules failed: {e}"))?;
        for pack_id in &matched_packs {
            let rows = stmt
                .query_map(params![pack_id], |r| r.get::<_, String>(0))
                .map_err(|e| format!("SQLite query rules for `{pack_id}` failed: {e}"))?;
            for row in rows {
                let json = row.map_err(|e| format!("SQLite row decode failed: {e}"))?;
                let spec: RefasterRuleSpec = serde_json::from_str(&json)
                    .map_err(|e| format!("corrupt rule spec JSON in SQLite DB: {e}"))?;
                activated_rules.push(spec);
            }
        }
    }

    let elapsed_us = t0.elapsed().as_micros();

    Ok(SqliteQueryResult {
        matched_packs,
        total_packs_in_db,
        total_rules_in_db,
        activated_rules,
        elapsed_us,
        manifest,
    })
}

pub type LoadedWorkspaceRules = (
    Vec<Box<dyn RulePlugin>>,
    Vec<RefasterYamlRule>,
    Vec<RefasterYamlRule>,
    SqliteQueryResult,
);

/// Loads manifest-matched rules from a compiled SQLite `.db` directly into Python, JS/TS, and Java rule vectors.
pub fn load_rules_from_sqlite_for_workspace(
    db_path: &Path,
    workspace_root: &Path,
) -> Result<LoadedWorkspaceRules, String> {
    let query = query_sqlite_for_workspace(db_path, workspace_root)?;
    let mut py_rules: Vec<Box<dyn RulePlugin>> = Vec::new();
    let mut jsts_rules: Vec<RefasterYamlRule> = Vec::new();
    let mut java_rules: Vec<RefasterYamlRule> = Vec::new();

    for spec in &query.activated_rules {
        match spec.language {
            Language::Python => py_rules.push(Box::new(RefasterYamlRule::new(spec.clone()))),
            Language::JsTs => jsts_rules.push(RefasterYamlRule::new(spec.clone())),
            Language::Java => java_rules.push(RefasterYamlRule::new(spec.clone())),
            Language::Rust | Language::Go | Language::CSharp | Language::Zig | Language::Cpp => {}
        }
    }
    Ok((py_rules, jsts_rules, java_rules, query))
}

/// Extracts `Language::Rust` Refaster rules from an already-queried SQLite result.
pub fn rust_rules_from_query(query: &SqliteQueryResult) -> Vec<RefasterYamlRule> {
    query
        .activated_rules
        .iter()
        .filter(|spec| spec.language == Language::Rust)
        .cloned()
        .map(RefasterYamlRule::new)
        .collect()
}

/// Extracts `Language::Go` Refaster rules from an already-queried SQLite result.
pub fn go_rules_from_query(query: &SqliteQueryResult) -> Vec<RefasterYamlRule> {
    query
        .activated_rules
        .iter()
        .filter(|spec| spec.language == Language::Go)
        .cloned()
        .map(RefasterYamlRule::new)
        .collect()
}

/// Extracts `Language::CSharp` Refaster rules from an already-queried SQLite result.
pub fn csharp_rules_from_query(query: &SqliteQueryResult) -> Vec<RefasterYamlRule> {
    query
        .activated_rules
        .iter()
        .filter(|spec| spec.language == Language::CSharp)
        .cloned()
        .map(RefasterYamlRule::new)
        .collect()
}

/// Extracts `Language::Zig` Refaster rules from an already-queried SQLite result.
pub fn zig_rules_from_query(query: &SqliteQueryResult) -> Vec<RefasterYamlRule> {
    query
        .activated_rules
        .iter()
        .filter(|spec| spec.language == Language::Zig)
        .cloned()
        .map(RefasterYamlRule::new)
        .collect()
}

/// Extracts `Language::Cpp` Refaster rules from an already-queried SQLite result.
pub fn cpp_rules_from_query(query: &SqliteQueryResult) -> Vec<RefasterYamlRule> {
    query
        .activated_rules
        .iter()
        .filter(|spec| spec.language == Language::Cpp)
        .cloned()
        .map(RefasterYamlRule::new)
        .collect()
}

/// Auto-discovers local `.riffty/rules/*.yml` files in a workspace root.
pub fn discover_local_workspace_rule_files(workspace_root: &Path) -> Vec<PathBuf> {
    let dir = workspace_root.join(".riffty").join("rules");
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut files = Vec::new();
    let _ = collect_yaml_dir(&dir, &mut files);
    files.sort();
    files
}

fn dep_matches(actual: &str, predicate: &str) -> bool {
    if let Some(prefix) = predicate.strip_suffix('*') {
        actual.starts_with(prefix)
    } else {
        actual == predicate
    }
}

fn lang_str(lang: Language) -> &'static str {
    match lang {
        Language::Python => "python",
        Language::Java => "java",
        Language::JsTs => "jsts",
        Language::Rust => "rust",
        Language::Go => "go",
        Language::CSharp => "csharp",
        Language::Zig => "zig",
        Language::Cpp => "cpp",
    }
}

fn sev_str(sev: YamlSeverity) -> &'static str {
    match sev {
        YamlSeverity::Error => "error",
        YamlSeverity::Warning => "warning",
        YamlSeverity::Info => "info",
    }
}

fn app_str(app: YamlApplicability) -> &'static str {
    match app {
        YamlApplicability::Safe => "safe",
        YamlApplicability::Unsafe => "unsafe",
        YamlApplicability::ManualOnly => "manual_only",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("riffty_{prefix}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn inline_tests_and_sqlite_manifest_activation_work_end_to_end() {
        let root = tmp_dir("rule_store_e2e");
        let rules_dir = root.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        fs::write(
            rules_dir.join("quarkus_otel.yml"),
            r#"pack: quarkus-otel
requires:
  maven:
    - "io.quarkus:quarkus-opentelemetry"
rules:
  - id: JAVA-OTEL-TEST-001
    language: java
    name: otel-tenant-id
    severity: error
    applicability: manual_only
    cwe: CWE-400
    finops_impact: cardinality
    message: "No tenant.id in OTel"
    pattern: '$SPAN.setAttribute("tenant.id", $VAL)'
    replace: '$SPAN.setAttribute("tenant.id", $VAL)'
    tests:
      must_match:
        - 'class A { void f() { span.setAttribute("tenant.id", id); } }'
      must_not_match:
        - 'class A { void f() { span.setAttribute("riffty.decision", "SAFE"); } }'
"#,
        )
        .unwrap();

        fs::write(
            rules_dir.join("npm_openai.yml"),
            r#"pack: npm-openai
requires:
  npm:
    - "openai"
rules:
  - id: JSTS-OPENAI-TEST-001
    language: jsts
    name: openai-clone
    severity: warning
    applicability: safe
    message: "Use structuredClone"
    pattern: 'JSON.parse(JSON.stringify($OBJ))'
    replace: 'structuredClone($OBJ)'
    tests:
      must_match:
        - 'const x = JSON.parse(JSON.stringify(a));'
      must_fix:
        - input: 'const x = JSON.parse(JSON.stringify(a));'
          expected: 'const x = structuredClone(a);'
      must_not_match:
        - 'const x = structuredClone(a);'
"#,
        )
        .unwrap();

        // 1. Test inline rule cases + idempotency
        let test_res = test_yaml_paths(std::slice::from_ref(&rules_dir)).unwrap();
        assert!(
            test_res.failures.is_empty(),
            "failures: {:?}",
            test_res.failures
        );
        assert_eq!(test_res.rules_checked, 2);
        assert_eq!(test_res.inline_cases_executed, 5);

        // 2. Compile to SQLite
        let db_path = root.join("riffty-rules.db");
        let compiled = compile_yaml_to_sqlite(&[rules_dir], &db_path).unwrap();
        assert_eq!(compiled.packs, 2);
        assert_eq!(compiled.rules, 2);
        assert_eq!(compiled.dependency_predicates, 2);

        // 3. Query against a Maven Quarkus workspace -> activates ONLY quarkus-otel (zero npm noise!)
        let maven_ws = root.join("maven_app");
        fs::create_dir_all(&maven_ws).unwrap();
        fs::write(
            maven_ws.join("pom.xml"),
            "<project><dependencies><dependency><groupId>io.quarkus</groupId><artifactId>quarkus-opentelemetry</artifactId></dependency></dependencies></project>",
        )
        .unwrap();

        let q_maven = query_sqlite_for_workspace(&db_path, &maven_ws).unwrap();
        assert_eq!(q_maven.matched_packs, vec!["quarkus-otel".to_string()]);
        assert_eq!(q_maven.activated_rules.len(), 1);
        assert_eq!(q_maven.activated_rules[0].id, "JAVA-OTEL-TEST-001");

        // 4. Query against an npm workspace -> activates ONLY npm-openai (zero Java noise!)
        let npm_ws = root.join("npm_app");
        fs::create_dir_all(&npm_ws).unwrap();
        fs::write(
            npm_ws.join("package.json"),
            r#"{"dependencies": {"openai": "^4.50.0"}}"#,
        )
        .unwrap();

        let q_npm = query_sqlite_for_workspace(&db_path, &npm_ws).unwrap();
        assert_eq!(q_npm.matched_packs, vec!["npm-openai".to_string()]);
        assert_eq!(q_npm.activated_rules.len(), 1);
        assert_eq!(q_npm.activated_rules[0].id, "JSTS-OPENAI-TEST-001");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rust_scaffold_inline_tests_and_cargo_sqlite_activation_work() {
        let root = std::env::temp_dir().join(format!("riffty_rs_store_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let rules_dir = root.join("rules");
        fs::create_dir_all(&rules_dir).unwrap();

        let yaml = scaffold_rule_yaml("tmp-guard", Language::Rust);
        fs::write(rules_dir.join("rust_tmp.yml"), &yaml).unwrap();

        let summary = test_yaml_paths(&[rules_dir.clone()]).unwrap();
        assert!(
            summary.failures.is_empty(),
            "Rust scaffold inline tests failed: {:?}",
            summary.failures
        );
        assert_eq!(summary.rules_checked, 1);

        let db_path = root.join("rust-rules.db");
        let compiled = compile_yaml_to_sqlite(&[rules_dir], &db_path).unwrap();
        assert_eq!(compiled.packs, 1);
        assert_eq!(compiled.rules, 1);

        let cargo_ws = root.join("cargo_app");
        fs::create_dir_all(&cargo_ws).unwrap();
        fs::write(
            cargo_ws.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1\"\n",
        )
        .unwrap();

        let q = query_sqlite_for_workspace(&db_path, &cargo_ws).unwrap();
        assert_eq!(q.matched_packs, vec!["tmp-guard".to_string()]);
        let rust_rules = rust_rules_from_query(&q);
        assert_eq!(rust_rules.len(), 1);
        assert_eq!(rust_rules[0].spec().intent, Some(crate::RuleIntent::Security));
        assert_eq!(rust_rules[0].spec().effect, Some(crate::RuleEffect::Injection));
        assert_eq!(
            rust_rules[0].spec().confidence,
            Some(crate::RuleConfidence::High)
        );
        assert_eq!(
            rust_rules[0].spec().tags,
            vec!["tempdir".to_string(), "filesystem".to_string()]
        );

        let facet_match = query_sqlite_rules_by_facets(
            &db_path,
            &RuleFacetFilter {
                language: Some("rust".to_string()),
                intent: Some("security".to_string()),
                effect: Some("injection".to_string()),
                confidence: Some("high".to_string()),
                tags: vec!["tempdir".to_string(), "filesystem".to_string()],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(facet_match.len(), 1);
        assert_eq!(facet_match[0].id, "CUSTOM-TMP_GUARD-001");

        let facet_miss = query_sqlite_rules_by_facets(
            &db_path,
            &RuleFacetFilter {
                intent: Some("performance".to_string()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(facet_miss.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}
