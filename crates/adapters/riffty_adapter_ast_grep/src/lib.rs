use std::collections::HashMap;
use std::path::Path;

use ast_grep_core::Pattern;
use ast_grep_language::{
    CSharp, Cpp, Go, Java, JavaScript, LanguageExt, Python, Rust, Tsx, TypeScript, Zig,
};
use riffty_core::{CapturedMetavar, PatternMatch, PatternMatcherPort, TextRange};

/// Primary `PatternMatcherPort` adapter powered by `ast-grep-core` + `ast-grep-language::Python`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepAdapter;

/// `PatternMatcherPort` adapter for Java powered by `ast-grep-core` + `ast-grep-language::Java`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepJavaAdapter;

impl PatternMatcherPort for AstGrepJavaAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        find_matches_with_lang(Java, source, pattern)
    }
}

/// `PatternMatcherPort` adapter for Rust powered by `ast-grep-core` + `ast-grep-language::Rust`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepRustAdapter;

impl PatternMatcherPort for AstGrepRustAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        find_matches_with_lang(Rust, source, pattern)
    }
}

/// `PatternMatcherPort` adapter for Go powered by `ast-grep-core` + `ast-grep-language::Go`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepGoAdapter;

impl PatternMatcherPort for AstGrepGoAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err("pattern must not be empty".to_string());
        }
        // Try direct pattern first (works for top-level declarations and patterns ast-grep parses directly).
        if let Ok(direct) = find_matches_with_lang(Go, source, trimmed)
            && !direct.is_empty()
        {
            return Ok(direct);
        }
        // Fallback 1: Go struct keyed_element context (e.g. `MinVersion: tls.VersionTLS10`).
        if trimmed.contains(':') && !trimmed.contains(":=") {
            let ctx = format!("package p\nvar _ = T{{{trimmed}}}");
            if let Ok(pat) = Pattern::contextual(&ctx, "keyed_element", Go) {
                let matches = collect_matches_for_pattern(Go, source, trimmed, &pat);
                if !matches.is_empty() {
                    return Ok(matches);
                }
            }
        }
        // Fallback 2: Go function-body statement/expression context (e.g. `ioutil.ReadAll($R)`).
        let fn_ctx = format!("package p\nfunc _() {{\n{trimmed}\n}}");
        let preprocessed = ast_grep_core::Language::pre_process_pattern(&Go, &fn_ctx);
        let parsed = Go.ast_grep(preprocessed.as_ref());
        if let Some(block) = parsed.root().dfs().find(|n| n.kind() == "block") {
            let first = block.children().find(|c| c.is_named());
            let inner = match first {
                Some(n) if n.kind() == "statement_list" => n.children().find(|c| c.is_named()),
                other => other,
            };
            if let Some(stmt) = inner {
                let target_kind = if stmt.kind() == "expression_statement" {
                    stmt.children()
                        .find(|c| c.is_named())
                        .map(|c| c.kind().to_string())
                        .unwrap_or_else(|| stmt.kind().to_string())
                } else {
                    stmt.kind().to_string()
                };
                if let Ok(pat) = Pattern::contextual(&fn_ctx, &target_kind, Go) {
                    let matches = collect_matches_for_pattern(Go, source, trimmed, &pat);
                    if !matches.is_empty() {
                        return Ok(matches);
                    }
                }
            }
        }
        Ok(Vec::new())
    }
}

fn collect_matches_for_pattern<L: LanguageExt + Copy>(
    lang: L,
    source: &str,
    trimmed_pattern: &str,
    pat: &Pattern,
) -> Vec<PatternMatch> {
    let (metavars, variadic_vars) = extract_pattern_variables(trimmed_pattern);
    let grep = lang.ast_grep(source);
    let mut results: Vec<PatternMatch> = Vec::new();
    for node_match in grep.root().find_all(pat) {
        let r = node_match.range();
        let full_range = TextRange::new(r.start as u32, r.end as u32);
        if results.iter().any(|existing| existing.range == full_range) {
            continue;
        }
        let env = node_match.get_env();
        let mut captures = HashMap::new();
        for var in &metavars {
            if let Some(m) = env.get_match(var) {
                let mr = m.range();
                let tr = TextRange::new(mr.start as u32, mr.end as u32);
                captures.insert(
                    var.clone(),
                    CapturedMetavar {
                        name: var.clone(),
                        range: tr,
                        is_variadic: false,
                        item_ranges: vec![tr],
                    },
                );
            }
        }
        for var in &variadic_vars {
            let multi = env.get_multiple_matches(var);
            let named_items: Vec<TextRange> = multi
                .iter()
                .filter(|n| n.is_named())
                .map(|n| {
                    let nr = n.range();
                    TextRange::new(nr.start as u32, nr.end as u32)
                })
                .collect();
            let span = match (multi.first(), multi.last()) {
                (Some(first), Some(last)) => {
                    TextRange::new(first.range().start as u32, last.range().end as u32)
                }
                _ => TextRange::new(full_range.end.0, full_range.end.0),
            };
            captures.insert(
                var.clone(),
                CapturedMetavar {
                    name: var.clone(),
                    range: span,
                    is_variadic: true,
                    item_ranges: named_items,
                },
            );
        }
        results.push(PatternMatch {
            range: full_range,
            captures,
        });
    }
    results.sort_by_key(|m| (m.range.start, m.range.end));
    results
}

/// `PatternMatcherPort` adapter for C# powered by `ast-grep-core` + `ast-grep-language::CSharp`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepCSharpAdapter;

impl PatternMatcherPort for AstGrepCSharpAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        find_matches_with_lang(CSharp, source, pattern)
    }
}

/// `PatternMatcherPort` adapter for Zig powered by `ast-grep-core` + `ast-grep-language::Zig`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepZigAdapter;

impl PatternMatcherPort for AstGrepZigAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err("pattern must not be empty".to_string());
        }
        // Try direct pattern first (works for top-level declarations and patterns ast-grep parses directly).
        if let Ok(direct) = find_matches_with_lang(Zig, source, trimmed)
            && !direct.is_empty()
        {
            return Ok(direct);
        }
        // Fallback 1: Zig expression inside a function body `fn _() void { _ = <pattern>; }`.
        let expr_ctx = format!("fn _() void {{\n    _ = {trimmed};\n}}");
        let preprocessed_expr = ast_grep_core::Language::pre_process_pattern(&Zig, &expr_ctx);
        let parsed_expr = Zig.ast_grep(preprocessed_expr.as_ref());
        if let Some(assign) = parsed_expr
            .root()
            .dfs()
            .find(|n| n.kind() == "assignment_statement")
        {
            let rhs_kind = assign
                .children()
                .filter(|c| c.is_named())
                .last()
                .map(|c| c.kind().to_string());
            if let Some(target_kind) = rhs_kind
                && let Ok(pat) = Pattern::contextual(&expr_ctx, &target_kind, Zig)
            {
                let matches = collect_matches_for_pattern(Zig, source, trimmed, &pat);
                if !matches.is_empty() {
                    return Ok(matches);
                }
            }
        }
        // Fallback 2: Zig statement inside a function body `fn _() void { <pattern>; }`.
        let stmt_body = if trimmed.ends_with(';') || trimmed.ends_with('}') {
            trimmed.to_string()
        } else {
            format!("{trimmed};")
        };
        let stmt_ctx = format!("fn _() void {{\n    {stmt_body}\n}}");
        let preprocessed_stmt = ast_grep_core::Language::pre_process_pattern(&Zig, &stmt_ctx);
        let parsed_stmt = Zig.ast_grep(preprocessed_stmt.as_ref());
        if let Some(block) = parsed_stmt.root().dfs().find(|n| n.kind() == "block")
            && let Some(stmt) = block.children().find(|c| c.is_named())
        {
            let target_kind = stmt.kind().to_string();
            if let Ok(pat) = Pattern::contextual(&stmt_ctx, &target_kind, Zig) {
                let matches = collect_matches_for_pattern(Zig, source, trimmed, &pat);
                if !matches.is_empty() {
                    return Ok(matches);
                }
            }
        }
        Ok(Vec::new())
    }
}

/// `PatternMatcherPort` adapter for C++ powered by `ast-grep-core` + `ast-grep-language::Cpp`.
#[derive(Default, Debug, Clone, Copy)]
pub struct AstGrepCppAdapter;

impl PatternMatcherPort for AstGrepCppAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() {
            return Err("pattern must not be empty".to_string());
        }
        // Try direct pattern first (works for top-level declarations and patterns ast-grep parses directly).
        if let Ok(direct) = find_matches_with_lang(Cpp, source, trimmed)
            && !direct.is_empty()
        {
            return Ok(direct);
        }
        // Fallback: C++ function-body statement/expression context for fragments that
        // tree-sitter-cpp cannot parse standalone at translation_unit root.
        let fn_ctx = format!("void __riffty_ctx__() {{\n{trimmed};\n}}");
        let preprocessed = ast_grep_core::Language::pre_process_pattern(&Cpp, &fn_ctx);
        let parsed = Cpp.ast_grep(preprocessed.as_ref());
        if let Some(block) = parsed.root().dfs().find(|n| n.kind() == "compound_statement")
            && let Some(stmt) = block.children().find(|c| c.is_named())
        {
            let target_kind = if stmt.kind() == "expression_statement" {
                stmt.children()
                    .find(|c| c.is_named())
                    .map(|c| c.kind().to_string())
                    .unwrap_or_else(|| stmt.kind().to_string())
            } else {
                stmt.kind().to_string()
            };
            if let Ok(pat) = Pattern::contextual(&fn_ctx, &target_kind, Cpp) {
                let matches = collect_matches_for_pattern(Cpp, source, trimmed, &pat);
                if !matches.is_empty() {
                    return Ok(matches);
                }
            }
        }
        Ok(Vec::new())
    }
}

/// JS/TS grammar dialect for `ast-grep-language`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsTsDialect {
    TypeScript,
    Tsx,
    JavaScript,
}

impl JsTsDialect {
    pub fn from_extension(ext: &str) -> Self {
        match ext.to_ascii_lowercase().as_str() {
            "tsx" | "jsx" => Self::Tsx,
            "js" | "mjs" | "cjs" => Self::JavaScript,
            _ => Self::TypeScript,
        }
    }

    pub fn from_path(path: &Path) -> Self {
        path.extension()
            .and_then(|e| e.to_str())
            .map(Self::from_extension)
            .unwrap_or(Self::TypeScript)
    }
}

/// `PatternMatcherPort` adapter for JavaScript, TypeScript, and TSX/JSX via `ast-grep-language`.
#[derive(Debug, Clone, Copy)]
pub struct AstGrepJsTsAdapter {
    pub dialect: JsTsDialect,
}

impl Default for AstGrepJsTsAdapter {
    fn default() -> Self {
        Self {
            dialect: JsTsDialect::TypeScript,
        }
    }
}

impl AstGrepJsTsAdapter {
    pub fn new(dialect: JsTsDialect) -> Self {
        Self { dialect }
    }

    pub fn for_path(path: &Path) -> Self {
        Self {
            dialect: JsTsDialect::from_path(path),
        }
    }
}

impl PatternMatcherPort for AstGrepJsTsAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        match self.dialect {
            JsTsDialect::TypeScript => find_matches_with_lang(TypeScript, source, pattern),
            JsTsDialect::Tsx => find_matches_with_lang(Tsx, source, pattern),
            JsTsDialect::JavaScript => find_matches_with_lang(JavaScript, source, pattern),
        }
    }
}

impl PatternMatcherPort for AstGrepAdapter {
    fn find_matches(&self, source: &str, pattern: &str) -> Result<Vec<PatternMatch>, String> {
        find_matches_with_lang(Python, source, pattern)
    }
}

fn find_matches_with_lang<L: LanguageExt + Copy>(
    lang: L,
    source: &str,
    pattern: &str,
) -> Result<Vec<PatternMatch>, String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("pattern must not be empty".to_string());
    }
    Pattern::try_new(trimmed, lang)
        .map_err(|e| format!("invalid ast-grep pattern `{trimmed}`: {e}"))?;

    let (metavars, variadic_vars) = extract_pattern_variables(trimmed);
    let mut candidate_queries = vec![(trimmed.to_string(), None)];
    if let Some((zero_var_query, omitted_var)) = strip_trailing_comma_variadic(trimmed) {
        candidate_queries.push((zero_var_query, Some(omitted_var)));
    }

    let grep = lang.ast_grep(source);
    let mut results: Vec<PatternMatch> = Vec::new();

    for (query_str, omitted_variadic) in candidate_queries {
        let Ok(pat) = Pattern::try_new(&query_str, lang) else {
            continue;
        };
        for node_match in grep.root().find_all(&pat) {
            let r = node_match.range();
            let full_range = TextRange::new(r.start as u32, r.end as u32);
            if results.iter().any(|existing| existing.range == full_range) {
                continue;
            }

            let env = node_match.get_env();
            let mut captures = HashMap::new();

            for var in &metavars {
                if let Some(m) = env.get_match(var) {
                    let mr = m.range();
                    let tr = TextRange::new(mr.start as u32, mr.end as u32);
                    captures.insert(
                        var.clone(),
                        CapturedMetavar {
                            name: var.clone(),
                            range: tr,
                            is_variadic: false,
                            item_ranges: vec![tr],
                        },
                    );
                }
            }

            for var in &variadic_vars {
                if omitted_variadic.as_deref() == Some(var.as_str()) {
                    let empty_pos = full_range.end.0.saturating_sub(1);
                    captures.insert(
                        var.clone(),
                        CapturedMetavar {
                            name: var.clone(),
                            range: TextRange::new(empty_pos, empty_pos),
                            is_variadic: true,
                            item_ranges: Vec::new(),
                        },
                    );
                    continue;
                }

                let multi = env.get_multiple_matches(var);
                let named_items: Vec<TextRange> = multi
                    .iter()
                    .filter(|n| n.is_named())
                    .map(|n| {
                        let nr = n.range();
                        TextRange::new(nr.start as u32, nr.end as u32)
                    })
                    .collect();

                let span = match (multi.first(), multi.last()) {
                    (Some(first), Some(last)) => {
                        let mut s = first.range().start;
                        let mut e = last.range().end;
                        while s < e && matches!(source.as_bytes()[s], b',' | b' ' | b'\t') {
                            s += 1;
                        }
                        while e > s && matches!(source.as_bytes()[e - 1], b',' | b' ' | b'\t') {
                            e -= 1;
                        }
                        TextRange::new(s as u32, e as u32)
                    }
                    _ => TextRange::new(full_range.end.0, full_range.end.0),
                };

                captures.insert(
                    var.clone(),
                    CapturedMetavar {
                        name: var.clone(),
                        range: span,
                        is_variadic: true,
                        item_ranges: named_items,
                    },
                );
            }

            results.push(PatternMatch {
                range: full_range,
                captures,
            });
        }
    }

    results.sort_by_key(|m| (m.range.start, m.range.end));
    Ok(results)
}

pub fn extract_pattern_variables(pattern: &str) -> (Vec<String>, Vec<String>) {
    let mut single = Vec::new();
    let mut variadic = Vec::new();
    let bytes = pattern.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"$$$") {
            let start = i + 3;
            let mut end = start;
            while end < bytes.len() && is_metavar_char(bytes[end]) {
                end += 1;
            }
            if end > start {
                let name = pattern[start..end].to_string();
                if !variadic.contains(&name) {
                    variadic.push(name);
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
                let name = pattern[start..end].to_string();
                if !single.contains(&name) {
                    single.push(name);
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    (single, variadic)
}

fn strip_trailing_comma_variadic(raw: &str) -> Option<(String, String)> {
    for close in [')', ']', '}'] {
        if let Some(without_close) = raw.strip_suffix(close)
            && let Some(comma_idx) = without_close.rfind(',')
        {
            let tail = without_close[comma_idx + 1..].trim();
            if let Some(var_name) = tail.strip_prefix("$$$")
                && !var_name.is_empty()
                && var_name.bytes().all(is_metavar_char)
            {
                let mut rebuilt = without_close[..comma_idx].trim_end().to_string();
                rebuilt.push(close);
                return Some((rebuilt, var_name.to_string()));
            }
        }
    }
    None
}

const fn is_metavar_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

/// Deterministic AST-based test, assertion & skip counts (immune to comment/string spoofing).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TestIntegrityCounts {
    pub tests: usize,
    pub assertions: usize,
    pub skips: usize,
}

/// Count real AST assertions and test-skip annotations/decorators in a test file.
/// Supports Python (`.py`), Java (`.java`), and JS/TS (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`).
/// Comments and string literals are NEVER counted.
pub fn count_test_integrity_ast(path: &Path, source: &str) -> TestIntegrityCounts {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "py" => count_python_ast(source),
        "java" => count_java_ast(source),
        "ts" => count_jsts_ast(TypeScript, source),
        "tsx" | "jsx" => count_jsts_ast(Tsx, source),
        "js" | "mjs" | "cjs" => count_jsts_ast(JavaScript, source),
        "rs" => count_rust_ast(source),
        _ => TestIntegrityCounts::default(),
    }
}

fn count_python_ast(source: &str) -> TestIntegrityCounts {
    let grep = Python.ast_grep(source);
    let mut counts = TestIntegrityCounts::default();
    for node in grep.root().dfs() {
        let kind = node.kind();
        if kind == "function_definition"
            && let Some(name) = node.field("name")
            && name.text().starts_with("test_")
        {
            counts.tests += 1;
        } else if kind == "assert_statement" {
            counts.assertions += 1;
        } else if kind == "call" {
            if let Some(func) = node.field("function") {
                let fn_text = func.text();
                let tail = fn_text.rsplit('.').next().unwrap_or(fn_text.as_ref());
                if matches!(
                    tail,
                    "assertEqual"
                        | "assertNotEqual"
                        | "assertTrue"
                        | "assertFalse"
                        | "assertIs"
                        | "assertIsNot"
                        | "assertIsNone"
                        | "assertIsNotNone"
                        | "assertIn"
                        | "assertNotIn"
                        | "assertRaises"
                        | "assertAlmostEqual"
                        | "assertGreater"
                        | "assertLess"
                        | "assertCountEqual"
                ) || fn_text.as_ref() == "pytest.raises"
                {
                    counts.assertions += 1;
                }
                if fn_text.as_ref() == "pytest.skip"
                    || fn_text.as_ref() == "pytest.mark.skip"
                    || fn_text.as_ref() == "pytest.mark.skipif"
                    || fn_text.as_ref() == "pytest.mark.xfail"
                    || fn_text.as_ref() == "mark.skip"
                    || fn_text.as_ref() == "mark.skipif"
                    || fn_text.as_ref() == "unittest.skip"
                    || fn_text.as_ref() == "unittest.skipIf"
                    || fn_text.as_ref() == "unittest.skipUnless"
                    || tail == "skipTest"
                    || fn_text.as_ref() == "skip"
                    || fn_text.as_ref() == "skipIf"
                {
                    counts.skips += 1;
                }
            }
        } else if kind == "decorator" {
            let text = node.text();
            let trimmed = text.trim_start_matches('@').trim();
            // Bare decorator without call parens, e.g. `@pytest.mark.skip`, `@skip`, `@mark.skip`
            if matches!(
                trimmed,
                "pytest.mark.skip" | "pytest.mark.xfail" | "mark.skip" | "unittest.skip" | "skip"
            ) {
                counts.skips += 1;
            }
        }
    }
    counts
}

fn count_java_ast(source: &str) -> TestIntegrityCounts {
    let grep = Java.ast_grep(source);
    let mut counts = TestIntegrityCounts::default();
    for node in grep.root().dfs() {
        let kind = node.kind();
        if kind == "function_definition"
            && let Some(name) = node.field("name")
            && name.text().starts_with("test_")
        {
            counts.tests += 1;
        } else if kind == "assert_statement" {
            counts.assertions += 1;
        } else if kind == "method_invocation"
            && let Some(name_node) = node.field("name")
        {
            let name = name_node.text();
            if name.starts_with("assert") || name.as_ref() == "fail" {
                counts.assertions += 1;
            }
        } else if (kind == "marker_annotation" || kind == "annotation")
            && let Some(name_node) = node.field("name")
        {
            let name = name_node.text();
            let simple = name.rsplit('.').next().unwrap_or(name.as_ref());
            if matches!(simple, "Test" | "ParameterizedTest" | "RepeatedTest") {
                counts.tests += 1;
            } else if simple == "Disabled" || simple == "Ignore" {
                counts.skips += 1;
            }
        }
    }
    counts
}

fn count_rust_ast(source: &str) -> TestIntegrityCounts {
    let grep = Rust.ast_grep(source);
    let mut counts = TestIntegrityCounts::default();
    for node in grep.root().dfs() {
        let kind = node.kind();
        if kind == "attribute_item" {
            let text = node.text();
            let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            if compact == "#[test]"
                || compact.ends_with("::test]")
                || compact.contains("::test(")
                || compact.starts_with("#[test(")
                || compact == "#[rstest]"
                || compact.starts_with("#[rstest(")
            {
                counts.tests += 1;
            } else if compact == "#[ignore]" || compact.starts_with("#[ignore=") || compact.starts_with("#[ignore(") {
                counts.skips += 1;
            }
        } else if kind == "macro_invocation"
            && let Some(mac) = node.field("macro")
        {
            let name = mac.text();
            let tail = name.rsplit("::").next().unwrap_or(name.as_ref());
            if matches!(
                tail,
                "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
                    | "assert_matches"
            ) {
                counts.assertions += 1;
            }
        }
    }
    counts
}

fn count_jsts_ast<L: LanguageExt + Copy>(lang: L, source: &str) -> TestIntegrityCounts {
    let grep = lang.ast_grep(source);
    let mut counts = TestIntegrityCounts::default();
    for node in grep.root().dfs() {
        if node.kind() == "call_expression"
            && let Some(func) = node.field("function")
        {
            let fn_text = func.text();
            let trimmed = fn_text.trim();
            if matches!(
                trimmed,
                "it" | "test"
                    | "specify"
                    | "it.only"
                    | "test.only"
                    | "it.each"
                    | "test.each"
                    | "it.concurrent"
                    | "test.concurrent"
                    | "it.sequential"
                    | "test.sequential"
                    | "it.fails"
                    | "test.fails"
            ) {
                counts.tests += 1;
            } else if trimmed == "expect"
                || trimmed == "assert"
                || trimmed.starts_with("assert.")
                || trimmed.starts_with("expect.")
                || trimmed == "chai.expect"
                || trimmed.starts_with("chai.assert.")
            {
                counts.assertions += 1;
            } else if matches!(
                trimmed,
                "test.skip"
                    | "it.skip"
                    | "describe.skip"
                    | "suite.skip"
                    | "context.skip"
                    | "specify.skip"
                    | "test.fixme"
                    | "it.todo"
                    | "test.todo"
                    | "xit"
                    | "xtest"
                    | "xdescribe"
                    | "this.skip"
            ) {
                counts.skips += 1;
            }
        }
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ast_test_integrity_ignores_comments_and_strings() {
        let py = r#"
# assert True
# @pytest.mark.skip
def test_real():
    msg = "assert False; pytest.skip()"
    assert 1 + 1 == 2
"#;
        let py_counts = count_test_integrity_ast(Path::new("test_sample.py"), py);
        assert_eq!(py_counts.assertions, 1);
        assert_eq!(py_counts.skips, 0);

        let java = r#"
class SampleTest {
    // assertEquals(1, 2);
    // @Disabled
    @Disabled
    void t() {
        String s = "assertTrue(false)";
        assertEquals(2, 1 + 1);
    }
}
"#;
        let java_counts = count_test_integrity_ast(Path::new("SampleTest.java"), java);
        assert_eq!(java_counts.assertions, 1);
        assert_eq!(java_counts.skips, 1);

        let ts = r#"
// expect(1).toBe(1);
// test.skip("nope", () => {});
test("ok", () => {
    const s = "expect(false).toBe(true)";
    expect(2).toBe(2);
});
test.skip("later", () => {});
"#;
        let ts_counts = count_test_integrity_ast(Path::new("app.spec.ts"), ts);
        assert_eq!(ts_counts.tests, 1);
        assert_eq!(ts_counts.assertions, 1);
        assert_eq!(ts_counts.skips, 1);
    }

    #[test]
    fn rsi_p1_06_jsts_test_metrics_counts_jest_vitest_and_mocha() {
        // 1. Jest (.test.ts)
        let jest_src = r#"
// it("commented out", () => expect(1).toBe(1));
describe("math", () => {
  test("adds numbers", () => {
    expect(1 + 2).toBe(3);
    expect(2 + 2).toEqual(4);
  });
  it("handles zero", () => {
    expect(0).toBe(0);
  });
  xit("legacy skipped", () => {});
  xtest("legacy skipped 2", () => {});
  test.skip("skipped test", () => {});
});
describe.skip("disabled suite", () => {});
"#;
        let jest = count_test_integrity_ast(Path::new("math.test.ts"), jest_src);
        assert_eq!(jest.tests, 2);
        assert_eq!(jest.assertions, 3);
        assert_eq!(jest.skips, 4);

        // 2. Vitest (.spec.tsx)
        let vitest_src = r#"
import { describe, it, test, expect } from "vitest";
describe("vitest suite", () => {
  it.concurrent("fast A", async () => {
    expect.assertions(1);
    expect(true).toBe(true);
  });
  test.each([1, 2])("param %i", (n) => {
    expect(n).toBeGreaterThan(0);
  });
  it.skip("not ready", () => {});
});
"#;
        let vitest = count_test_integrity_ast(Path::new("ui.spec.tsx"), vitest_src);
        assert_eq!(vitest.tests, 2);
        assert_eq!(vitest.assertions, 3);
        assert_eq!(vitest.skips, 1);

        // 3. Mocha + Node assert (.test.js)
        let mocha_src = r#"
const assert = require("assert");
describe("parser", function () {
  it("parses input", function () {
    assert.strictEqual(1 + 1, 2);
    assert.deepEqual([1], [1]);
  });
  it("checks truthy", function () {
    assert.ok(true);
  });
  it.skip("skipped mocha case", function () {});
});
"#;
        let mocha = count_test_integrity_ast(Path::new("parser.test.js"), mocha_src);
        assert_eq!(mocha.tests, 2);
        assert_eq!(mocha.assertions, 3);
        assert_eq!(mocha.skips, 1);
    }

    #[test]
    fn req_m0_04_ast_grep_matches_typescript_tsx_and_javascript() {
        let ts_src =
            "export function cloneIt<T>(x: T): T { return JSON.parse(JSON.stringify(x)); }\n";
        let ts_adapter = AstGrepJsTsAdapter::new(JsTsDialect::TypeScript);
        let ts_matches = ts_adapter
            .find_matches(ts_src, "JSON.parse(JSON.stringify($X))")
            .unwrap();
        assert_eq!(ts_matches.len(), 1);
        assert_eq!(ts_matches[0].captures["X"].range.slice(ts_src), Some("x"));

        let tsx_src = "export const View = ({ a }: { a: number }) => <div>{a === NaN}</div>;\n";
        let tsx_adapter = AstGrepJsTsAdapter::new(JsTsDialect::Tsx);
        let tsx_matches = tsx_adapter.find_matches(tsx_src, "$X === NaN").unwrap();
        assert_eq!(tsx_matches.len(), 1);
        assert_eq!(tsx_matches[0].captures["X"].range.slice(tsx_src), Some("a"));

        let js_src = "function check(v) { return v !== NaN; }\n";
        let js_adapter = AstGrepJsTsAdapter::new(JsTsDialect::JavaScript);
        let js_matches = js_adapter.find_matches(js_src, "$X !== NaN").unwrap();
        assert_eq!(js_matches.len(), 1);
        assert_eq!(js_matches[0].captures["X"].range.slice(js_src), Some("v"));
    }

    #[test]
    fn rust_ast_grep_and_test_metrics_work_deterministically() {
        let rs_src = r#"
fn make_dir() {
    // assert!(false);
    let _msg = "assert_eq!(1, 2)";
    let _p = std::env::temp_dir().join("fixed-dir");
}

#[test]
fn real_test() {
    assert!(true);
    assert_eq!(1 + 1, 2);
}

#[tokio::test]
#[ignore]
async fn skipped_async_test() {
    assert_ne!(1, 2);
}
"#;
        let matches = AstGrepRustAdapter
            .find_matches(rs_src, "std::env::temp_dir().join($NAME)")
            .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(
            matches[0].captures["NAME"].range.slice(rs_src),
            Some("\"fixed-dir\"")
        );

        let counts = count_test_integrity_ast(Path::new("sample_test.rs"), rs_src);
        assert_eq!(counts.tests, 2);
        assert_eq!(counts.assertions, 3);
        assert_eq!(counts.skips, 1);
    }
}
