use ast_grep_core::Pattern;
use ast_grep_language::{LanguageExt, Rust};
use riffty_adapter_refaster::{RefasterYamlRule, evaluate_rust_refaster_rules};
use riffty_core::{
    AnalysisProvenance, AnalysisTier, AnalyzePassRequest, AnalyzePassResponse, Applicability,
    ByteOffset, Diagnostic, Edit, FileId, Fix, Language, LanguageAnalyzerPort, LineIndex, Severity,
    TextRange,
};

#[derive(Debug, Clone, Copy)]
pub struct RuleDoc {
    pub id: &'static str,
    pub name: &'static str,
    pub language: Language,
    pub severity: Severity,
    pub default_applicability: &'static str,
    pub summary: &'static str,
    pub rationale: &'static str,
    pub bad_example: &'static str,
    pub good_example: &'static str,
    pub reference_url: Option<&'static str>,
}

/// Documentation metadata for all built-in Tier 1 Rust rules (used by `riffty explain` and SARIF).
pub fn rust_fast_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "RS-001",
            name: "rust-sec-predictable-temp-dir",
            language: Language::Rust,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid predictable paths under `std::env::temp_dir().join(\"...\")` (CWE-377).",
            rationale: "On multi-user Unix systems, world-writable `/tmp` allows local attackers to pre-create predictable directories/symlinks and hijack extracted binaries or files. Use `tempfile::tempdir()` with 0700 permissions.",
            bad_example: "let dir = std::env::temp_dir().join(\"app-update\");",
            good_example: "let dir = tempfile::tempdir()?;",
            reference_url: Some("https://cwe.mitre.org/data/definitions/377.html"),
        },
        RuleDoc {
            id: "RS-002",
            name: "rust-sec-shell-command-injection",
            language: Language::Rust,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid passing dynamic `format!(...)` strings to `Command::new(\"sh\"|\"bash\"|\"cmd\")` with `-c` (CWE-78).",
            rationale: "Invoking a shell with interpolated arguments enables OS command injection. Pass the executable and discrete arguments directly to `Command::new(prog).args([...])`.",
            bad_example: "Command::new(\"sh\").arg(\"-c\").arg(format!(\"rm -rf {path}\"));",
            good_example: "std::fs::remove_dir_all(path)?;",
            reference_url: Some("https://cwe.mitre.org/data/definitions/78.html"),
        },
        RuleDoc {
            id: "RS-003",
            name: "rust-sec-unsafe-missing-safety-comment",
            language: Language::Rust,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Every `unsafe { ... }` block must be preceded by an explicit `// SAFETY:` invariant comment.",
            rationale: "Required by the ANSSI Rust Security Guide, The Rustonomicon, and Google Rust Style Guide to make soundness invariants auditable.",
            bad_example: "unsafe { *ptr = 1; }",
            good_example: "// SAFETY: `ptr` is non-null, properly aligned, and uniquely owned.\nunsafe { *ptr = 1; }",
            reference_url: Some("https://anssi-fr.github.io/rust-guide/"),
        },
        RuleDoc {
            id: "RS-004",
            name: "rust-bug-std-lock-across-await",
            language: Language::Rust,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid holding a blocking `Mutex::lock()`/`RwLock` guard across an `.await` point.",
            rationale: "Holding a `std::sync::MutexGuard` across `.await` can deadlock multi-threaded async executors (Mara Bos, Rust Atomics & Locks; Tokio guidelines). Drop the guard before `.await` or use `tokio::sync::Mutex`.",
            bad_example: "let g = lock.lock().unwrap();\ndo_async().await;\nuse_guard(&g);",
            good_example: "{ let val = *lock.lock().unwrap(); }\ndo_async().await;",
            reference_url: Some("https://marabos.nl/atomics/"),
        },
        RuleDoc {
            id: "RS-005",
            name: "rust-sec-tls-danger-accept-invalid",
            language: Language::Rust,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Never disable TLS certificate or hostname verification (`danger_accept_invalid_certs(true)`) in production code (CWE-295).",
            rationale: "Disabling certificate or hostname validation exposes connections to trivial Man-in-the-Middle attacks.",
            bad_example: "reqwest::Client::builder().danger_accept_invalid_certs(true)",
            good_example: "reqwest::Client::builder().danger_accept_invalid_certs(false)",
            reference_url: Some("https://cwe.mitre.org/data/definitions/295.html"),
        },
        RuleDoc {
            id: "RS-006",
            name: "rust-bug-prod-unwrap",
            language: Language::Rust,
            severity: Severity::Info,
            default_applicability: "ManualOnly",
            summary: "Avoid `.unwrap()` in non-test production code; propagate errors with `?` or handle explicitly.",
            rationale: "ANSSI Rust Security Guide recommends avoiding panic vectors in production services to prevent single-request Denial of Service.",
            bad_example: "let cfg = std::fs::read_to_string(path).unwrap();",
            good_example: "let cfg = std::fs::read_to_string(path)?;",
            reference_url: Some("https://anssi-fr.github.io/rust-guide/"),
        },
        RuleDoc {
            id: "RS-007",
            name: "rust-perf-quadratic-string-concat-loop",
            language: Language::Rust,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid quadratic string reallocation (`s = format!(\"{s}...\")` or `s = s + ...`) inside a loop.",
            rationale: "Rebuilding a String via `format!` or `+` on every iteration copies the entire prefix in O(n^2) time (The Rust Performance Book). Prefer `s.push_str(...)` or `std::fmt::Write`.",
            bad_example: "for x in items { out = format!(\"{out}{x}\"); }",
            good_example: "for x in items { out.push_str(x); }",
            reference_url: Some("https://nnethercote.github.io/perf-book/heap-allocations.html"),
        },
        RuleDoc {
            id: "RS-008",
            name: "rust-perf-vec-new-in-known-loop",
            language: Language::Rust,
            severity: Severity::Info,
            default_applicability: "ManualOnly",
            summary: "Pre-allocate `Vec::with_capacity(...)` before pushing in a bounded loop.",
            rationale: "Avoids repeated heap reallocations and memcpy growth cycles (The Rust Performance Book).",
            bad_example: "let mut out = Vec::new();\nfor i in 0..n { out.push(i); }",
            good_example: "let mut out = Vec::with_capacity(n);\nfor i in 0..n { out.push(i); }",
            reference_url: Some("https://nnethercote.github.io/perf-book/heap-allocations.html"),
        },
        RuleDoc {
            id: "RS-009",
            name: "rust-sec-secret-file-default-umask",
            language: Language::Rust,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Set restrictive `0o600` permissions on `OpenOptions` creation when writing secret/config files (CWE-276).",
            rationale: "Creating a file with default umask and calling `chmod 0600` afterwards leaves a TOCTOU window where local users can read secrets.",
            bad_example: "OpenOptions::new().write(true).create(true).open(&secret_path)",
            good_example: "OpenOptions::new().write(true).create(true).mode(0o600).open(&secret_path)",
            reference_url: Some("https://cwe.mitre.org/data/definitions/276.html"),
        },
        RuleDoc {
            id: "RS-010",
            name: "rust-sec-unsafe-transmute",
            language: Language::Rust,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Audit `std::mem::transmute` carefully and document size, alignment, and validity invariants (`// SAFETY:`).",
            rationale: "Misusing `mem::transmute` causes immediate Undefined Behavior (The Rustonomicon). Prefer safe conversions (`from_ne_bytes`, `bytemuck`, `as`).",
            bad_example: "let y: u64 = unsafe { std::mem::transmute(x) };",
            good_example: "let y = u64::from_ne_bytes(bytes);",
            reference_url: Some("https://doc.rust-lang.org/nomicon/transmutes.html"),
        },
    ]
}

#[derive(Default)]
pub struct RustFastAnalyzer {
    pub refaster_rules: Vec<RefasterYamlRule>,
}

impl RustFastAnalyzer {
    pub fn with_refaster_rules(refaster_rules: Vec<RefasterYamlRule>) -> Self {
        Self { refaster_rules }
    }
}

impl LanguageAnalyzerPort for RustFastAnalyzer {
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

            let mut file_diags = Vec::new();
            if !is_rust_test_path(&wf.relative_path) {
                file_diags.extend(analyze_rust_builtin(wf.file_id, &wf.source));
            }
            if !self.refaster_rules.is_empty() {
                file_diags.extend(evaluate_rust_refaster_rules(
                    wf.file_id,
                    &wf.relative_path,
                    &wf.source,
                    &self.refaster_rules,
                ));
            }

            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&wf.file_id).map(Vec::as_slice).unwrap_or(&[]);
                file_diags.retain(|d| allowed.iter().any(|sp| sp.intersects(d.range)));
            }
            diagnostics.extend(file_diags);
        }

        diagnostics.sort_by(|a, b| {
            a.file_id
                .cmp(&b.file_id)
                .then(a.range.start.cmp(&b.range.start))
                .then(a.range.end.cmp(&b.range.end))
                .then(a.rule_id.cmp(&b.rule_id))
        });

        Ok(AnalyzePassResponse {
            diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Rust,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-rust (in-process, 10 built-in rules + {} custom YAML rule(s))",
                    self.refaster_rules.len()
                )),
                degraded_reason: None,
                remediation_hint: Some(
                    "Rust currently runs at Tier 1 (tree-sitter-rust + Refaster YAML); Tier 2 semantic analysis (ra_ap_hir / cargo-clippy bridge) is planned for Phase 4.".to_string(),
                ),
            },
        })
    }
}

fn is_rust_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm == "tests.rs"
        || norm.ends_with("/tests.rs")
        || norm.ends_with("_test.rs")
        || norm.ends_with("_tests.rs")
        || norm.contains("_tests/")
        || norm == "test_utils.rs"
        || norm.ends_with("/test_utils.rs")
        || norm.contains("/test_utils/")
        || norm.starts_with("benches/")
        || norm.contains("/benches/")
        || norm.starts_with("examples/")
        || norm.contains("/examples/")
        || norm.ends_with("_fuzz.rs")
        || norm.contains("/fuzz/")
        || norm.contains("/generated/")
        || norm.ends_with("/generated.rs")
}

fn is_suppressed(line_index: &LineIndex, source: &str, start: ByteOffset, rule_id: &str) -> bool {
    let line = line_index.line_of(start);
    let check_line = |l: u32| -> bool {
        let text = line_index.line_slice(source, l);
        let Some(pos) = text.find("riffty:") else {
            return false;
        };
        let rest = &text[pos + "riffty:".len()..];
        let Some(ig) = rest.find("ignore") else {
            return false;
        };
        let after = rest[ig + "ignore".len()..].trim_start();
        if let Some(bracketed) = after.strip_prefix('[')
            && let Some(end) = bracketed.find(']')
        {
            let ids = &bracketed[..end];
            ids.split(',').any(|id| {
                let t = id.trim();
                t == "*" || t.eq_ignore_ascii_case(rule_id)
            })
        } else {
            true
        }
    };
    check_line(line) || (line > 1 && check_line(line - 1))
}

/// Computes byte ranges of non-production blocks (`#[cfg(test)]`, `#[cfg(kani)]`,
/// `#[test]`, `#[tokio::test]`, `#[async_std::test]`, `#[rstest]`) so production-only
/// rules never flag unit tests or formal verification harnesses embedded inside `src/*.rs`.
fn cfg_test_ranges(source: &str) -> Vec<TextRange> {
    let grep = Rust.ast_grep(source);
    let mut ranges = Vec::new();
    for node in grep.root().dfs() {
        if node.kind() == "attribute_item" {
            let compact: String = node.text().chars().filter(|c| !c.is_whitespace()).collect();
            let is_non_prod_attr = compact == "#[cfg(test)]"
                || compact == "#[cfg(kani)]"
                || compact == "#[test]"
                || compact.starts_with("#[tokio::test")
                || compact.starts_with("#[async_std::test")
                || compact.starts_with("#[rstest");
            if is_non_prod_attr {
                // Skip past any stacked sibling attributes to reach the annotated item.
                let mut target = node.next();
                while let Some(ref n) = target {
                    if n.kind() == "attribute_item" || n.kind() == "line_comment" || n.kind() == "block_comment" {
                        target = n.next();
                    } else {
                        break;
                    }
                }
                if let Some(item) = target {
                    let r = item.range();
                    ranges.push(TextRange::new(r.start as u32, r.end as u32));
                }
            }
        }
    }
    ranges
}

fn in_cfg_test(ranges: &[TextRange], pos: ByteOffset) -> bool {
    ranges.iter().any(|r| pos >= r.start && pos < r.end)
}

fn line_has_safety_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("safety:") || lower.contains("# safety")
}

fn has_preceding_safety_comment(line_index: &LineIndex, source: &str, start: ByteOffset) -> bool {
    let line = line_index.line_of(start);
    // Check the same line first.
    let same = line_index.line_slice(source, line);
    if line_has_safety_marker(same) {
        return true;
    }
    // Walk upwards through contiguous comment / blank / attribute lines (up to 25 lines)
    // so thorough multi-line `// SAFETY:` justifications (e.g. 16-20 lines) are always recognized.
    let mut cur = line;
    let mut steps = 0usize;
    while cur > 1 && steps < 25 {
        cur -= 1;
        steps += 1;
        let text = line_index.line_slice(source, cur);
        if line_has_safety_marker(text) {
            return true;
        }
        let trimmed = text.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("#[")
        {
            continue;
        }
        // Stop once we hit a non-comment code line after checking a 1-line immediate neighbor.
        if steps > 1 {
            break;
        }
    }
    false
}

/// Returns true if `node` or an enclosing item has `#[allow(clippy::undocumented_unsafe_blocks)]`.
fn has_allow_undocumented_unsafe<D: ast_grep_core::Doc>(
    source: &str,
    node: &ast_grep_core::Node<'_, D>,
) -> bool {
    if source.contains("#![allow(clippy::undocumented_unsafe_blocks)]")
        || source.contains("#![expect(clippy::undocumented_unsafe_blocks)]")
    {
        return true;
    }
    let check_prev_attrs = |n: &ast_grep_core::Node<'_, D>| -> bool {
        let mut prev = n.prev();
        while let Some(p) = prev {
            let pk = p.kind();
            if pk == "attribute_item" {
                let t = p.text();
                if t.contains("undocumented_unsafe_blocks") {
                    return true;
                }
                prev = p.prev();
            } else if pk == "line_comment" || pk == "block_comment" {
                prev = p.prev();
            } else {
                break;
            }
        }
        false
    };
    if check_prev_attrs(node) {
        return true;
    }
    for anc in node.ancestors() {
        if check_prev_attrs(&anc) {
            return true;
        }
    }
    false
}

/// Checks whether a node (such as `unsafe_block` or `mem::transmute`) or its enclosing
/// `unsafe_block` / `let_declaration` / `expression_statement` / `call_expression` /
/// `unsafe fn` has a preceding `// SAFETY:` or `/// # Safety` comment.
fn has_safety_comment_in_context<D: ast_grep_core::Doc>(
    line_index: &LineIndex,
    source: &str,
    node: &ast_grep_core::Node<'_, D>,
) -> bool {
    if has_preceding_safety_comment(line_index, source, ByteOffset(node.range().start as u32)) {
        return true;
    }
    for anc in node.ancestors() {
        let k = anc.kind();
        if matches!(
            k.as_ref(),
            "unsafe_block"
                | "let_declaration"
                | "expression_statement"
                | "call_expression"
                | "closure_expression"
        ) && has_preceding_safety_comment(
            line_index,
            source,
            ByteOffset(anc.range().start as u32),
        ) {
            return true;
        }
        if k == "function_item" {
            // Recognize `/// # Safety` doc comments on `unsafe fn` definitions.
            let ftxt = anc.text();
            if ftxt.contains("unsafe fn ")
                && has_preceding_safety_comment(
                    line_index,
                    source,
                    ByteOffset(anc.range().start as u32),
                )
            {
                return true;
            }
            break;
        }
        if k == "mod_item" {
            break;
        }
    }
    false
}

/// Returns true if `expr` evaluates directly to a blocking `.lock()` guard
/// (unwrapping through `?`, `.unwrap()`, `.expect(...)`), rather than a derived value,
/// a `tokio::sync::Mutex::lock()` future, or a non-sync domain `.lock()` method (e.g. `workspace.lock()`).
fn is_blocking_lock_guard_expr<D: ast_grep_core::Doc>(
    expr: &ast_grep_core::Node<'_, D>,
    allow_bare_lock: bool,
) -> bool {
    let kind = expr.kind();
    match kind.as_ref() {
        "try_expression" | "parenthesized_expression" => expr
            .children()
            .next()
            .is_some_and(|c| is_blocking_lock_guard_expr(&c, true)),
        "await_expression" => false,
        "call_expression" => {
            if let Some(func) = expr.field("function")
                && func.kind() == "field_expression"
                && let Some(field) = func.field("field")
            {
                let m = field.text();
                if m == "lock" {
                    // Require either `?`/`.unwrap()`/`.expect(...)` (std::sync::Mutex returns Result)
                    // or explicit parking_lot / stdio lock evidence so bare `tokio::sync::Mutex::lock()`
                    // futures and domain methods like `workspace.lock()` are not flagged.
                    if allow_bare_lock {
                        return true;
                    }
                    let full = expr.text();
                    return full.contains("stdin()") || full.contains("stdout()") || full.contains("stderr()");
                }
                if (m == "unwrap" || m == "expect")
                    && let Some(recv) = func.field("value")
                {
                    return is_blocking_lock_guard_expr(&recv, true);
                }
            }
            false
        }
        _ => false,
    }
}

/// Returns true if the subtree rooted at `node` contains any `await_expression`
/// (not crossing into nested `async` blocks/closures/functions).
fn contains_await_in_same_async<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    if node.kind() == "await_expression" {
        return true;
    }
    for child in node.children() {
        let ck = child.kind();
        if matches!(ck.as_ref(), "function_item" | "async_block" | "closure_expression") {
            continue;
        }
        if contains_await_in_same_async(&child) {
            return true;
        }
    }
    false
}

/// Returns true if a node contains a blocking `.lock()` call (not `.lock().await`).
fn contains_blocking_lock_call<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    for n in node.dfs() {
        if n.kind() == "call_expression"
            && let Some(func) = n.field("function")
            && func.kind() == "field_expression"
            && func.field("field").is_some_and(|f| f.text() == "lock")
            && n.parent().is_none_or(|p| p.kind() != "await_expression")
        {
            return true;
        }
    }
    false
}

/// Extracts the simple identifier bound by a `let` pattern (e.g. `g` from `let mut g = ...`).
fn extract_let_ident<D: ast_grep_core::Doc>(let_node: &ast_grep_core::Node<'_, D>) -> Option<String> {
    let pat = let_node.field("pattern")?;
    let txt = pat.text();
    let trimmed = txt.trim().strip_prefix("mut ").unwrap_or(txt.trim()).trim();
    if !trimmed.is_empty()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Finds the byte range of the `.lock()` call inside `node`, falling back to `node.range()`.
fn lock_call_range<D: ast_grep_core::Doc>(
    node: &ast_grep_core::Node<'_, D>,
    source_len: usize,
) -> TextRange {
    for n in node.dfs() {
        if n.kind() == "call_expression"
            && let Some(func) = n.field("function")
            && func.kind() == "field_expression"
            && let Some(field) = func.field("field")
            && field.text() == "lock"
        {
            let r = field.range();
            let start = (r.start.saturating_sub(1)) as u32;
            let end = (r.end + 2).min(source_len) as u32;
            return TextRange::new(start, end);
        }
    }
    let r = node.range();
    TextRange::new(r.start as u32, r.end as u32)
}

fn analyze_rust_builtin(file_id: FileId, source: &str) -> Vec<Diagnostic> {
    let grep = Rust.ast_grep(source);
    let root = grep.root();
    let line_index = LineIndex::new(source);
    let test_ranges = cfg_test_ranges(source);
    let mut out = Vec::new();

    // RS-001: std::env::temp_dir().join("literal")
    if let Ok(pat) = Pattern::try_new("std::env::temp_dir().join($LIT)", Rust) {
        for m in root.find_all(&pat) {
            let r = m.range();
            let range = TextRange::new(r.start as u32, r.end as u32);
            if in_cfg_test(&test_ranges, range.start)
                || is_suppressed(&line_index, source, range.start, "RS-001")
            {
                continue;
            }
            if let Some(lit) = m.get_env().get_match("LIT")
                && lit.kind() == "string_literal"
            {
                out.push(Diagnostic {
                    rule_id: "RS-001".to_string(),
                    rule_name: "rust-sec-predictable-temp-dir".to_string(),
                    severity: Severity::Error,
                    file_id,
                    range,
                    message: "Predictable temp path `std::env::temp_dir().join(...)` is vulnerable to /tmp race/symlink hijacking (CWE-377); use `tempfile::tempdir()`.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }
        }
    }

    // RS-005: danger_accept_invalid_certs(true) / danger_accept_invalid_hostnames(true)
    for (pat_str, method) in [
        ("$OBJ.danger_accept_invalid_certs(true)", "danger_accept_invalid_certs"),
        ("$OBJ.danger_accept_invalid_hostnames(true)", "danger_accept_invalid_hostnames"),
    ] {
        if let Ok(pat) = Pattern::try_new(pat_str, Rust) {
            for m in root.find_all(&pat) {
                let r = m.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if in_cfg_test(&test_ranges, range.start)
                    || is_suppressed(&line_index, source, range.start, "RS-005")
                {
                    continue;
                }
                let text = m.text();
                let fixed = text.replacen("(true)", "(false)", 1);
                out.push(Diagnostic {
                    rule_id: "RS-005".to_string(),
                    rule_name: "rust-sec-tls-danger-accept-invalid".to_string(),
                    severity: Severity::Error,
                    file_id,
                    range,
                    message: format!("TLS verification disabled via `{method}(true)` (CWE-295)."),
                    type_proof: None,
                    fix: Some(Fix {
                        title: format!("Enable TLS verification (`{method}(false)`)"),
                        edits: vec![Edit {
                            range,
                            replacement: fixed,
                        }],
                        required_imports: Vec::new(),
                        applicability: Applicability::Safe,
                    }),
                });
            }
        }
    }

    // Single DFS pass for RS-002, RS-003, RS-004, RS-006, RS-007, RS-008, RS-009, RS-010
    for node in root.dfs() {
        let kind = node.kind();
        let r = node.range();
        let range = TextRange::new(r.start as u32, r.end as u32);
        if in_cfg_test(&test_ranges, range.start) {
            continue;
        }

        // RS-003: unsafe_block without preceding // SAFETY:
        if kind == "unsafe_block"
            && !has_allow_undocumented_unsafe(source, &node)
            && !has_safety_comment_in_context(&line_index, source, &node)
            && !is_suppressed(&line_index, source, range.start, "RS-003")
        {
            out.push(Diagnostic {
                rule_id: "RS-003".to_string(),
                rule_name: "rust-sec-unsafe-missing-safety-comment".to_string(),
                severity: Severity::Warning,
                file_id,
                range,
                message: "`unsafe` block is missing a preceding `// SAFETY:` invariant comment (ANSSI / Rustonomicon).".to_string(),
                type_proof: None,
                fix: None,
            });
        }

        // RS-002: Command::new("sh"|"bash"|"cmd") ... .arg("-c") ... format!(...)
        if kind == "call_expression" {
            let txt = node.text();
            if (txt.contains("Command::new(\"sh\")")
                || txt.contains("Command::new(\"bash\")")
                || txt.contains("Command::new(\"cmd\")"))
                && txt.contains("\"-c\"")
                && txt.contains("format!(")
                && node
                    .parent()
                    .is_none_or(|p| p.kind() != "call_expression" && p.kind() != "field_expression")
                && !is_suppressed(&line_index, source, range.start, "RS-002")
            {
                out.push(Diagnostic {
                    rule_id: "RS-002".to_string(),
                    rule_name: "rust-sec-shell-command-injection".to_string(),
                    severity: Severity::Error,
                    file_id,
                    range,
                    message: "Shell command constructed with `format!(...)` passed to `-c` risks OS command injection (CWE-78).".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }

            // RS-009: OpenOptions::new()...create(true)...open(...) on secret/key/token/config without .mode(
            // Skip Windows-only OpenOptions builders where Unix `.mode(0o600)` does not exist.
            let is_windows_open_options = txt.contains("share_mode(")
                || txt.contains("custom_flags(")
                || txt.contains("access_mode(")
                || txt.contains("FILE_FLAG_");
            if !is_windows_open_options
                && txt.contains("OpenOptions::new()")
                && txt.contains(".create(true)")
                && txt.contains(".open(")
                && !txt.contains(".mode(")
                && (txt.to_ascii_lowercase().contains("secret")
                    || txt.to_ascii_lowercase().contains("token")
                    || txt.to_ascii_lowercase().contains("key")
                    || txt.to_ascii_lowercase().contains("cred")
                    || txt.to_ascii_lowercase().contains("config"))
                && node
                    .parent()
                    .is_none_or(|p| p.kind() != "call_expression" && p.kind() != "field_expression")
                && !is_suppressed(&line_index, source, range.start, "RS-009")
            {
                out.push(Diagnostic {
                    rule_id: "RS-009".to_string(),
                    rule_name: "rust-sec-secret-file-default-umask".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: "`OpenOptions` creates a sensitive file with default umask before setting permissions (CWE-276); set `.mode(0o600)` on creation.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }

            // RS-010: mem::transmute without // SAFETY:
            if (txt.starts_with("std::mem::transmute") || txt.starts_with("mem::transmute"))
                && !has_safety_comment_in_context(&line_index, source, &node)
                && !is_suppressed(&line_index, source, range.start, "RS-010")
            {
                out.push(Diagnostic {
                    rule_id: "RS-010".to_string(),
                    rule_name: "rust-sec-unsafe-transmute".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: "`mem::transmute` without documented `// SAFETY:` size/alignment/validity proof (Rustonomicon).".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }

            // RS-006: .unwrap() in production code
            if let Some(func) = node.field("function")
                && func.kind() == "field_expression"
                && func.field("field").is_some_and(|f| f.text() == "unwrap")
                && !is_suppressed(&line_index, source, range.start, "RS-006")
            {
                out.push(Diagnostic {
                    rule_id: "RS-006".to_string(),
                    rule_name: "rust-bug-prod-unwrap".to_string(),
                    severity: Severity::Info,
                    file_id,
                    range,
                    message: "Production `.unwrap()` can panic on unexpected input (ANSSI); prefer `?` or explicit error handling.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }
        }

        // RS-004: blocking .lock() guard held across .await inside async function
        if kind == "function_item" {
            let fn_txt = node.text();
            if fn_txt.trim_start().starts_with("async ")
                || fn_txt.contains(" async fn ")
                || fn_txt.starts_with("pub async fn ")
            {
                if let Some(body) = node.field("body") {
                    for inner in body.dfs() {
                        let ik = inner.kind();
                        // Case A: `let g = m.lock()...;` where a subsequent sibling in the
                        // *same* lexical block awaits before `drop(g)`.
                        if ik == "let_declaration"
                            && let Some(val) = inner.field("value")
                            && is_blocking_lock_guard_expr(&val, source.contains("parking_lot"))
                        {
                            let guard_ident = extract_let_ident(&inner);
                            let mut held_across_await = false;
                            let mut sib = inner.next();
                            while let Some(s) = sib {
                                if let Some(ref gname) = guard_ident {
                                    let stxt = s.text();
                                    if stxt.contains(&format!("drop({gname})"))
                                        || stxt.contains(&format!("mem::drop({gname})"))
                                    {
                                        break;
                                    }
                                }
                                if contains_await_in_same_async(&s) {
                                    held_across_await = true;
                                    break;
                                }
                                sib = s.next();
                            }
                            if held_across_await {
                                let lock_range = lock_call_range(&val, source.len());
                                if !is_suppressed(&line_index, source, lock_range.start, "RS-004") {
                                    out.push(Diagnostic {
                                        rule_id: "RS-004".to_string(),
                                        rule_name: "rust-bug-std-lock-across-await".to_string(),
                                        severity: Severity::Error,
                                        file_id,
                                        range: lock_range,
                                        message: "Blocking `.lock()` guard appears to be held across `.await` in an `async fn`; drop the guard before awaiting or use `tokio::sync::Mutex`.".to_string(),
                                        type_proof: None,
                                        fix: None,
                                    });
                                }
                            }
                        }

                        // Case B: Temporary `.lock()` guard in `if let` / `while let` / `match`
                        // scrutinee lives across `.await` inside the branch body.
                        if ik == "match_expression"
                            && let Some(scrutinee) = inner.field("value")
                            && let Some(match_body) = inner.field("body")
                            && contains_blocking_lock_call(&scrutinee)
                            && contains_await_in_same_async(&match_body)
                        {
                            let lock_range = lock_call_range(&scrutinee, source.len());
                            if !is_suppressed(&line_index, source, lock_range.start, "RS-004") {
                                out.push(Diagnostic {
                                    rule_id: "RS-004".to_string(),
                                    rule_name: "rust-bug-std-lock-across-await".to_string(),
                                    severity: Severity::Error,
                                    file_id,
                                    range: lock_range,
                                    message: "Blocking `.lock()` temporary guard in `match` scrutinee is held across `.await` in match arm; bind/copy the value before awaiting.".to_string(),
                                    type_proof: None,
                                    fix: None,
                                });
                            }
                        } else if ik == "if_expression"
                            && let Some(cond) = inner.field("condition")
                            && cond.kind() == "let_condition"
                            && contains_blocking_lock_call(&cond)
                            && inner
                                .field("consequence")
                                .is_some_and(|c| contains_await_in_same_async(&c))
                        {
                            let lock_range = lock_call_range(&cond, source.len());
                            if !is_suppressed(&line_index, source, lock_range.start, "RS-004") {
                                out.push(Diagnostic {
                                    rule_id: "RS-004".to_string(),
                                    rule_name: "rust-bug-std-lock-across-await".to_string(),
                                    severity: Severity::Error,
                                    file_id,
                                    range: lock_range,
                                    message: "Blocking `.lock()` temporary guard in `if let` is held across `.await` in the branch body; copy/clone before awaiting.".to_string(),
                                    type_proof: None,
                                    fix: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        // RS-007: quadratic string concat inside loop (`s = format!("{s}...")` or `s = s + ...`)
        if matches!(kind.as_ref(), "for_expression" | "while_expression" | "loop_expression") {
            let loop_txt = node.text();
            if let Ok(pat) = Pattern::try_new("$VAR = format!($$$ARGS)", Rust) {
                for m in node.find_all(&pat) {
                    if let Some(var) = m.get_env().get_match("VAR") {
                        let vname = var.text();
                        let full = m.text();
                        if (full.contains(&format!("{{{vname}}}"))
                            || full.contains(&format!(", {vname}")))
                            && !is_suppressed(
                                &line_index,
                                source,
                                ByteOffset(m.range().start as u32),
                                "RS-007",
                            )
                        {
                            out.push(Diagnostic {
                                rule_id: "RS-007".to_string(),
                                rule_name: "rust-perf-quadratic-string-concat-loop".to_string(),
                                severity: Severity::Warning,
                                file_id,
                                range: TextRange::new(m.range().start as u32, m.range().end as u32),
                                message: format!("Quadratic string reallocation `{vname} = format!(...)` inside loop; prefer `{vname}.push_str(...)` or `write!`."),
                                type_proof: None,
                                fix: None,
                            });
                        }
                    }
                }
            }
            // RS-008: Vec::new() immediately before bounded `for ... in 0..` loop pushing into it
            if kind == "for_expression"
                && loop_txt.contains(" in 0..")
                && loop_txt.contains(".push(")
                && let Some(prev) = node
                    .prev()
                    .or_else(|| node.parent().and_then(|p| p.prev()))
                && prev.kind() == "let_declaration"
                && prev.field("value").is_some_and(|v| {
                    let vt = v.text();
                    let t = vt.trim();
                    t == "Vec::new()" || t == "std::vec::Vec::new()"
                })
                && extract_let_ident(&prev)
                    .is_some_and(|vname| loop_txt.contains(&format!("{vname}.push(")))
                && !is_suppressed(
                    &line_index,
                    source,
                    ByteOffset(prev.range().start as u32),
                    "RS-008",
                )
            {
                out.push(Diagnostic {
                    rule_id: "RS-008".to_string(),
                    rule_name: "rust-perf-vec-new-in-known-loop".to_string(),
                    severity: Severity::Info,
                    file_id,
                    range: TextRange::new(prev.range().start as u32, prev.range().end as u32),
                    message: "`Vec::new()` populated in a bounded `0..n` loop; pre-allocate with `Vec::with_capacity(n)`.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use riffty_core::WorkspaceFile;
    use std::path::PathBuf;

    fn run_analyzer(src: &str, rules: Vec<RefasterYamlRule>) -> Vec<Diagnostic> {
        let analyzer = RustFastAnalyzer::with_refaster_rules(rules);
        let wf = WorkspaceFile {
            file_id: FileId(0),
            path: PathBuf::from("src/lib.rs"),
            relative_path: "src/lib.rs".to_string(),
            source: src.to_string(),
        };
        let req = AnalyzePassRequest {
            workspace_root: std::path::Path::new("."),
            files: &[wf],
            scoped_ranges: None,
            rules_paths: &[],
            allow_unsafe: false,
            pass_index: 0,
        };
        analyzer.analyze_pass(&req).unwrap().diagnostics
    }

    #[test]
    fn detects_rs_security_bug_and_perf_rules_and_respects_suppression() {
        let src = r#"
use std::process::Command;
use std::fs::OpenOptions;

pub fn demo(user: &str, n: usize, ptr: *mut i32) {
    let _tmp = std::env::temp_dir().join("cdcx-update");
    let _suppressed = std::env::temp_dir().join("ok"); // riffty: ignore[RS-001]
    let _ = Command::new("sh").arg("-c").arg(format!("echo {user}")).status();
    unsafe { *ptr = 1; }
    // SAFETY: ptr is valid and aligned.
    unsafe { *ptr = 2; }
    let _c = reqwest::Client::builder().danger_accept_invalid_certs(true);
    let _f = OpenOptions::new().write(true).create(true).open(&secret_path);
    let mut s = String::new();
    for item in ["a", "b"] {
        s = format!("{s}{item}");
    }
    let mut v = Vec::new();
    for i in 0..n {
        v.push(i);
    }
}

pub async fn deadlock(m: &std::sync::Mutex<i32>) {
    let g = m.lock().unwrap();
    other_async().await;
    println!("{g}");
}

#[cfg(test)]
mod tests {
    #[test]
    fn ignored_in_cfg_test() {
        let _tmp = std::env::temp_dir().join("unit-test-only");
        let _x: i32 = Some(1).unwrap();
    }
}
"#;
        let diags = run_analyzer(src, Vec::new());
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(ids.contains(&"RS-001"), "missing RS-001 in {ids:?}");
        assert_eq!(ids.iter().filter(|&&id| id == "RS-001").count(), 1, "RS-001 must skip suppressed & #[cfg(test)]");
        assert!(ids.contains(&"RS-002"), "missing RS-002 in {ids:?}");
        assert_eq!(ids.iter().filter(|&&id| id == "RS-003").count(), 1, "RS-003 must skip // SAFETY: block");
        assert!(ids.contains(&"RS-004"), "missing RS-004 in {ids:?}");
        assert!(ids.contains(&"RS-005"), "missing RS-005 in {ids:?}");
        assert!(ids.contains(&"RS-007"), "missing RS-007 in {ids:?}");
        assert!(ids.contains(&"RS-008"), "missing RS-008 in {ids:?}");
        assert!(ids.contains(&"RS-009"), "missing RS-009 in {ids:?}");

        // RS-005 emits Safe autofix
        let rs005 = diags.iter().find(|d| d.rule_id == "RS-005").unwrap();
        let fix = rs005.fix.as_ref().expect("RS-005 should have Safe fix");
        assert_eq!(fix.applicability, Applicability::Safe);
        assert!(fix.edits[0].replacement.contains("danger_accept_invalid_certs(false)"));
    }

    #[test]
    fn rust_fast_catalog_has_all_10_rules() {
        assert_eq!(rust_fast_rule_catalog().len(), 10);
    }

    #[test]
    fn runs_custom_rust_refaster_yaml_rules() {
        let yaml = r#"
rules:
  - id: CUST-RS-001
    language: rust
    name: custom-tmp
    severity: error
    applicability: safe
    message: "Use tempfile"
    pattern: 'std::env::temp_dir().join($X)'
    replace: 'tempfile::tempdir()'
"#;
        let rules = RefasterYamlRule::rust_rules_from_str(yaml).unwrap();
        let diags = run_analyzer("fn f() { let _d = std::env::temp_dir().join(\"x\"); }\n", rules);
        let cust = diags.iter().find(|d| d.rule_id == "CUST-RS-001").unwrap();
        assert_eq!(
            cust.fix.as_ref().unwrap().edits[0].replacement,
            "tempfile::tempdir()"
        );
    }

    #[test]
    fn rs004_respects_lexical_blocks_temporaries_and_if_let_match_scopes() {
        let src = r#"
use std::sync::Mutex;

pub async fn safe_scoped_lock(m: &Mutex<Vec<i32>>) {
    {
        let mut g = m.lock().unwrap();
        g.push(1);
    }
    do_async().await;
}

pub async fn safe_temporary_match_and_stdin(m: &Mutex<Option<i32>>) {
    let val = match m.lock().unwrap().as_ref() {
        Some(v) => *v,
        None => 0,
    };
    let mut buf = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::stdin().lock(), &mut buf);
    do_async(val).await;
}

pub async fn safe_explicit_drop(m: &Mutex<i32>) {
    let g = m.lock().unwrap();
    let v = *g;
    drop(g);
    do_async(v).await;
}

pub async fn real_bug_if_let_holds_temp_across_await(m: &Mutex<Option<i32>>) {
    if let Some(v) = m.lock().unwrap().as_ref() {
        do_async(*v).await;
    }
}

pub async fn real_bug_match_holds_temp_across_await(m: &Mutex<Option<i32>>) {
    match m.lock().unwrap().as_ref() {
        Some(v) => do_async(*v).await,
        None => {}
    }
}
"#;
        let diags = run_analyzer(src, Vec::new());
        let rs004: Vec<_> = diags.iter().filter(|d| d.rule_id == "RS-004").collect();
        assert_eq!(
            rs004.len(),
            2,
            "Expected exactly 2 RS-004 findings (if-let + match), got: {rs004:?}"
        );
    }

    #[test]
    fn rs010_recognizes_multiline_safety_comment_above_unsafe_block() {
        let src = r#"
pub fn documented_transmute(x: u64) -> f64 {
    // SAFETY: line 1 explaining invariant
    // line 2 explaining lifetime
    // line 3 explaining alignment
    // line 4 explaining validity
    let y = unsafe {
        std::mem::transmute::<u64, f64>(x)
    };
    y
}

pub fn undocumented_transmute(x: u64) -> f64 {
    unsafe { std::mem::transmute::<u64, f64>(x) }
}
"#;
        let diags = run_analyzer(src, Vec::new());
        let rs010: Vec<_> = diags.iter().filter(|d| d.rule_id == "RS-010").collect();
        assert_eq!(rs010.len(), 1, "Expected 1 RS-010 (undocumented only), got: {rs010:?}");
    }

    #[test]
    fn rs008_skips_vec_macro_preallocation() {
        let src = r#"
pub fn preallocated_matrix(n: usize) -> Vec<Vec<usize>> {
    let mut refs: Vec<Vec<usize>> = vec![Vec::new(); n];
    for i in 0..n {
        refs[i].push(i);
    }
    refs
}
"#;
        let diags = run_analyzer(src, Vec::new());
        let rs008: Vec<_> = diags.iter().filter(|d| d.rule_id == "RS-008").collect();
        assert!(rs008.is_empty(), "Expected 0 RS-008 for vec![Vec::new(); n], got: {rs008:?}");
    }

    #[test]
    fn skips_kani_tokio_test_windows_open_options_and_non_sync_lock() {
        let src = r#"
use std::fs::OpenOptions;

#[cfg(kani)]
fn kani_proof() {
    let _x: i32 = unsafe { std::mem::transmute(1u32) };
}

#[tokio::test]
#[ignore]
async fn inline_async_test() {
    let _v = Some(1).unwrap();
}

pub async fn domain_lock_not_mutex(workspace: &Workspace) {
    let lock = workspace.lock();
    do_async(lock).await;
}

pub fn windows_state_file(secret_path: &std::path::Path) {
    let _ = OpenOptions::new()
        .write(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(secret_path);
}

#[allow(clippy::undocumented_unsafe_blocks)]
pub fn allowed_unsafe(ptr: *const i32) -> i32 {
    unsafe { *ptr }
}

/// # Safety
/// Caller must guarantee `ptr` is valid.
pub unsafe fn doc_safety_unsafe_fn(ptr: *const i32) -> i32 {
    unsafe { *ptr }
}

pub fn closure_lowercase_safety(ptr: *const i32) {
    // safety: pointer is initialized once
    INIT.call_once(|| unsafe {
        let _ = *ptr;
    });
}
"#;
        let diags = run_analyzer(src, Vec::new());
        assert!(
            diags.is_empty(),
            "Expected 0 diagnostics on kani/tokio::test/domain lock/windows OpenOptions/documented unsafe, got: {diags:?}"
        );
        assert!(is_rust_test_path("src/devices/net/test_utils.rs"));
        assert!(is_rust_test_path("src/vmm/src/generated/virtio_net.rs"));
        assert!(is_rust_test_path("ext/node/ops/llhttp/tests.rs"));
        assert!(is_rust_test_path("benches/wide_event.rs"));
        assert!(!is_rust_test_path("src/vmm/src/lib.rs"));
    }
}
