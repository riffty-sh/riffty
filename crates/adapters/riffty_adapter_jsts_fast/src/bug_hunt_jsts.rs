//! RSI-P0-02: 9 JS/TS 0-Token AST/CFG Bug-Discovery Rules (`oxc_ast`).
//!
//! Designed for high-signal defect discovery (`riffty check --profile bug-hunt`)
//! with zero false positives on test suites (`test/`, `tests/`, `*.test.*`, `*.spec.*`).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use oxc_ast::ast::{
    Argument, ArrowFunctionBody, ArrowFunctionExpression, AssignmentExpression, BinaryOperator,
    BindingPattern, CallExpression, Class, ClassElement, ConditionalExpression, Declaration,
    ExportDefaultDeclarationKind, Expression, FormalParameters, Function, IfStatement,
    LogicalExpression, LogicalOperator, MethodDefinition, MethodDefinitionKind, NewExpression,
    ObjectPropertyKind, Program, PropertyKey, ReturnStatement, Statement, TemplateLiteral,
    UnaryOperator, VariableDeclaration, VariableDeclarationKind,
};
use oxc_ast_visit::{Visit, walk};
use oxc_semantic::ScopeFlags;
use oxc_span::GetSpan;
use riffty_core::{Diagnostic, FileId, Language, LineIndex, Severity, TextRange};

use crate::{
    JsTsRuleDoc, extract_string_literal, is_ident_expr, is_jsts_line_suppressed,
    is_static_member_call,
};

/// Documentation metadata for all 9 RSI-P0-02 JS/TS bug-discovery rules.
pub const BUG_HUNT_JSTS_RULE_DOCS: &[JsTsRuleDoc] = &[
    JsTsRuleDoc {
        id: "JSTS-TYPEOF-NULL-001",
        name: "typeof-object-null-guard",
        language: Language::JsTs,
        severity: Severity::Error,
        default_applicability: "ManualOnly",
        summary: "`typeof x === \"object\"` matches `null` unless guarded with `x !== null` / `x &&`.",
        rationale: "In JavaScript, `typeof null === \"object\"`. Checking `typeof x === \"object\"` without a non-null guard allows `null` through and causes `TypeError` on property access or `Object.keys(x)`.",
        bad_example: "if (typeof input === \"object\") { Object.keys(input); }",
        good_example: "if (input !== null && typeof input === \"object\") { Object.keys(input); }",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Operators/typeof#typeof_null",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-STATIC-TZOFFSET-001",
        name: "static-timezone-offset-cache",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Avoid caching `(new Date()).getTimezoneOffset()` at module or plugin initialization time.",
        rationale: "A system timezone offset captured once at load time freezes the current DST state and produces wrong UTC conversions for dates on the opposite side of a DST transition.",
        bad_example: "const localOffset = new Date().getTimezoneOffset();",
        good_example: "const getOffsetFor = (d) => d.getTimezoneOffset();",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Date/getTimezoneOffset",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-MUTATE-ARG-001",
        name: "mutate-caller-argument",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Avoid mutating a caller-supplied argument in place (`.sort()`/`.reverse()`/`.splice()` or repeated uncloned `.add()`/`.subtract()`).",
        rationale: "Array methods `.sort()`, `.reverse()`, and `.splice()` mutate their receiver in place, corrupting caller-owned arrays. Similarly, calling `.add()`/`.subtract()` repeatedly on an uncloned date/time parameter corrupts mutable instances.",
        bad_example: "static merge(intervals) { return intervals.sort((a, b) => a.s - b.s); }",
        good_example: "static merge(intervals) { return intervals.slice().sort((a, b) => a.s - b.s); }",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array/toSorted",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-MATHFLOOR-SIGNED-001",
        name: "math-floor-signed-division",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "`Math.floor()` on signed duration/offset division rounds negative values toward `-Infinity` instead of `0`; use `Math.trunc()`.",
        rationale: "When decomposing signed milliseconds, durations, or timezone offsets into units (e.g., `Math.floor(ms / MS_PER_HOUR)`), negative values round away from zero (e.g., `-1500 / 1000` becomes `-2` instead of `-1`). Use `Math.trunc()`.",
        bad_example: "const hours = Math.floor(ms / MILLISECONDS_A_HOUR);",
        good_example: "const hours = Math.trunc(ms / MILLISECONDS_A_HOUR);",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Math/trunc",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-FALSY-ZERO-MAP-001",
        name: "falsy-zero-map-fallback",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Avoid `map[key] || fallback` when the lookup table can legitimately yield numeric `0`.",
        rationale: "JavaScript's `||` operator treats `0` as falsy and silently substitutes `fallback`. Use nullish coalescing (`??`) or an explicit `!== undefined` check for numeric lookup tables.",
        bad_example: "const value = { year: diff / 12, month: diff }[unit] || rawMs;",
        good_example: "const value = { year: diff / 12, month: diff }[unit] ?? rawMs;",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Operators/Nullish_coalescing",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-DATE-UTC-CENTURY-TRAP-001",
        name: "date-utc-century-trap",
        language: Language::JsTs,
        severity: Severity::Error,
        default_applicability: "ManualOnly",
        summary: "`Date.UTC(year, ...)` / `new Date(year, ...)` maps years `0–99` to `1900–1999` without a `setUTCFullYear`/`setFullYear` guard.",
        rationale: "ECMAScript legacy date constructors add `1900` to two-digit years `0..99`. Always follow `Date.UTC(year, ...)` / `new Date(year, ...)` with `setUTCFullYear(year)` / `setFullYear(year)` when `year` can be `< 100`.",
        bad_example: "function dayOfWeek(year, month, day) { return new Date(Date.UTC(year, month - 1, day)).getUTCDay(); }",
        good_example: "function dayOfWeek(year, month, day) { const d = new Date(Date.UTC(year, month - 1, day)); if (year >= 0 && year < 100) d.setUTCFullYear(year); return d.getUTCDay(); }",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Date/UTC",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-MUTABLE-CONST-ARRAY-LEAK-001",
        name: "mutable-const-array-leak",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Returning an internal module-level `const` array directly leaks mutable state to callers.",
        rationale: "Callers that invoke `.reverse()`, `.sort()`, or `.push()` on the returned array silently mutate shared module-level state for the entire process. Return a shallow copy (`arr.slice()` / `[...arr]`) or `Object.freeze()` the array.",
        bad_example: "const MONTHS = [\"Jan\", \"Feb\"];\nexport function months() { return MONTHS; }",
        good_example: "const MONTHS = [\"Jan\", \"Feb\"];\nexport function months() { return MONTHS.slice(); }",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/freeze",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-DOMAIN-CTOR-FINITE-001",
        name: "domain-ctor-missing-finite-guard",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Numeric domain constructor/factory accepts `NaN`/`Infinity` without a `Number.isFinite()` / `isNaN` guard.",
        rationale: "`typeof x === \"number\"` is `true` for `NaN`, `Infinity`, and `-Infinity`, and range comparisons (`x < -MAX || x > MAX`) evaluate to `false` for `NaN`. Guard numeric domain constructors with `Number.isFinite(x)`.",
        bad_example: "static fromSeconds(seconds) { if (typeof seconds !== \"number\") throw new Error(); return new DateTime(seconds * 1000); }",
        good_example: "static fromSeconds(seconds) { if (!Number.isFinite(seconds)) throw new Error(); return new DateTime(seconds * 1000); }",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Number/isFinite",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-UNROUNDED-MOD-FORMAT-001",
        name: "unrounded-modulo-in-format",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Formatting unrounded modulo (`x % N`) in a padded/template string can emit floating-point artifacts (e.g. `50.60000000000002`).",
        rationale: "When formatting offsets, seconds, or milliseconds with `% 60` or `% 1000`, fractional or negative inputs produce unrounded floating-point strings when interpolated or zero-padded. Round or truncate (`Math.round`/`Math.trunc`/`Math.floor`) before formatting.",
        bad_example: "const minutes = Math.abs(offset % 60); return `${padStart(minutes, 2)}`;",
        good_example: "const minutes = Math.floor(Math.abs(offset % 60)); return `${padStart(minutes, 2)}`;",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Operators/Remainder",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-SORT-NO-COMPARE-001",
        name: "array-sort-without-compare",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "Calling `.sort()` without a comparator function sorts elements lexicographically as strings.",
        rationale: "JavaScript's `Array.prototype.sort()` converts elements to strings and compares UTF-16 code units when no compare function is passed (e.g. `[10, 2, 1].sort()` yields `[1, 10, 2]`, and DateTime/object arrays sort by `.toString()`). Always pass a comparator `(a, b) => ...` unless sorting a known string array.",
        bad_example: "const sorted = dateTimes.map(toDateTime).filter(ok).sort();",
        good_example: "const sorted = dateTimes.map(toDateTime).filter(ok).sort((a, b) => a.toMillis() - b.toMillis());",
        reference_url: Some(
            "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Array/sort",
        ),
    },
    JsTsRuleDoc {
        id: "JSTS-SEC-CFG-GUARD-DOMINANCE-001",
        name: "cfg-guard-dominance-bypass",
        language: Language::JsTs,
        severity: Severity::Error,
        default_applicability: "ManualOnly",
        summary: "Early `return` inside a `catch` block of a validator/authorizer bypasses a subsequent `if (...) throw` security guard.",
        rationale: "When a `validate*`/`authorize*`/`check*`/`verify*` function returns early from a `catch` fallback branch before trailing `if (...) throw` checks (such as `.git` or permission guards), every caller hitting the fallback silently bypasses those security invariants.",
        bad_example: "export async function validatePath(p, root) { try { resolved = await realpath(p); } catch { return initialPath; } if (isForbidden(resolved)) throw new Error(); return resolved; }",
        good_example: "export async function validatePath(p, root) { try { resolved = await realpath(p); } catch { resolved = initialPath; } if (isForbidden(resolved)) throw new Error(); return resolved; }",
        reference_url: Some("https://cwe.mitre.org/data/definitions/863.html"),
    },
    JsTsRuleDoc {
        id: "JSTS-SEC-SANDBOX-SECRET-FILE-001",
        name: "sandbox-secret-file-exposure",
        language: Language::JsTs,
        severity: Severity::Error,
        default_applicability: "ManualOnly",
        summary: "Writing a private key or secret file with POSIX `0o600`/`0o400` mode inside a same-UID sandbox runtime without `denyRead`/`credentialDenyOnly` isolation.",
        rationale: "On macOS Seatbelt and Linux bwrap, sandboxed child processes execute under the same UID as the host. POSIX mode `0o600` provides zero isolation against untrusted sandboxed code unless the key path is explicitly added to `denyRead` / `credentialDenyOnly` (or kept in memory only).",
        bad_example: "writeFileSync(keyPath, keyPem, { mode: 0o600 });",
        good_example: "// Keep ephemeral key in memory only, or add keyPath to credentialDenyOnly / denyRead.",
        reference_url: Some("https://cwe.mitre.org/data/definitions/732.html"),
    },
    JsTsRuleDoc {
        id: "JSTS-SEC-SPAWN-ENV-SCRUB-001",
        name: "spawn-unscrubbed-env",
        language: Language::JsTs,
        severity: Severity::Warning,
        default_applicability: "ManualOnly",
        summary: "`spawn()`/`execFile()` called without an explicit `env` object inherits full `process.env` (including CI tokens and workflow secrets).",
        rationale: "Node.js `child_process.spawn` defaults `options.env` to `process.env`. In CI actions, plugin installers, or agent/sandbox runners, omitting `env` leaks ambient credentials and OIDC tokens to child subprocesses. Pass a scrubbed `env` object explicitly.",
        bad_example: "spawn(cli, args, { stdio: \"inherit\" });",
        good_example: "spawn(cli, args, { stdio: \"inherit\", env: buildScrubbedEnv() });",
        reference_url: Some("https://cwe.mitre.org/data/definitions/526.html"),
    },
];

/// Returns `true` when `path` belongs to a test, spec, mock, fixture, or benchmark suite.
/// Bug-hunt heuristics skip test suites so intentional negative/edge-case test fixtures
/// never produce false positives.
pub fn is_test_path(path: &Path) -> bool {
    for comp in path.components() {
        let s = comp.as_os_str().to_string_lossy().to_ascii_lowercase();
        if matches!(
            s.as_str(),
            "test"
                | "tests"
                | "__tests__"
                | "spec"
                | "specs"
                | "__mocks__"
                | "fixtures"
                | "__fixtures__"
                | "bench"
                | "benches"
                | "benchmark"
                | "benchmarks"
        ) {
            return true;
        }
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower.contains(".test.")
            || lower.contains(".spec.")
            || lower.contains(".mock.")
            || lower.contains(".fixture.")
            || lower.ends_with("_test.js")
            || lower.ends_with("_test.ts")
        {
            return true;
        }
    }
    false
}

/// Runs all 9 RSI-P0-02 JS/TS 0-token bug-discovery rules on a parsed `oxc` Program.
pub fn analyze_bug_hunt_rules(
    file_id: FileId,
    path: &Path,
    source: &str,
    program: &Program<'_>,
    line_index: &LineIndex,
) -> Vec<Diagnostic> {
    if is_test_path(path) {
        return Vec::new();
    }

    // Pre-collect module-level mutable `const` array bindings (Rule 7) and
    // module-level numeric lookup maps (Rule 5).
    let mut module_const_arrays: HashSet<String> = HashSet::new();
    let mut module_numeric_maps: HashSet<String> = HashSet::new();
    collect_module_bindings(program, &mut module_const_arrays, &mut module_numeric_maps);

    let path_lower = path.to_string_lossy().to_ascii_lowercase();
    let src_lower = source.to_ascii_lowercase();
    let check_sandbox_secret_file = (path_lower.contains("sandbox")
        || src_lower.contains("sandbox")
        || src_lower.contains("seatbelt")
        || src_lower.contains("bwrap")
        || src_lower.contains("mitmca")
        || src_lower.contains("mitm-ca"))
        && !source.contains("denyRead")
        && !source.contains("credentialDenyOnly");
    let check_spawn_env_scrub = path_lower.contains("plugin")
        || path_lower.contains("action")
        || path_lower.contains("sandbox")
        || path_lower.contains("agent")
        || path_lower.contains("mcp")
        || src_lower.contains("process.env")
        || src_lower.contains("plugin")
        || src_lower.contains("github_token")
        || src_lower.contains("all_inputs");

    let mut visitor = BugHuntVisitor {
        file_id,
        source,
        line_index,
        module_const_arrays,
        module_numeric_maps,
        check_sandbox_secret_file,
        check_spawn_env_scrub,
        in_exported_api: false,
        in_exported_class: false,
        func_depth: 0,
        diagnostics: Vec::new(),
    };

    visitor.analyze_program(program);
    visitor.diagnostics
}

fn collect_module_bindings(
    program: &Program<'_>,
    const_arrays: &mut HashSet<String>,
    numeric_maps: &mut HashSet<String>,
) {
    for stmt in &program.body {
        match stmt {
            Statement::VariableDeclaration(decl) => {
                collect_var_decl_bindings(decl, const_arrays, numeric_maps);
            }
            Statement::ExportDeclaration(exp) => {
                if let Declaration::VariableDeclaration(decl) = &exp.declaration {
                    collect_var_decl_bindings(decl.as_ref(), const_arrays, numeric_maps);
                }
            }
            _ => {}
        }
    }
}

fn collect_var_decl_bindings(
    decl: &VariableDeclaration<'_>,
    const_arrays: &mut HashSet<String>,
    numeric_maps: &mut HashSet<String>,
) {
    for d in &decl.declarations {
        let BindingPattern::BindingIdentifier(id) = &d.id else {
            continue;
        };
        let Some(init) = &d.init else {
            continue;
        };
        let init = init.without_parentheses();
        let name = id.name.as_str().to_string();
        if decl.kind == VariableDeclarationKind::Const
            && matches!(init, Expression::ArrayExpression(_))
        {
            const_arrays.insert(name.clone());
        }
        if expr_is_numeric_zero_map(init) {
            numeric_maps.insert(name);
        }
    }
}

fn expr_is_numeric_zero_map(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::ObjectExpression(obj) => {
            !obj.properties.is_empty()
                && obj.properties.iter().any(|p| match p {
                    ObjectPropertyKind::ObjectProperty(prop) => {
                        is_numeric_zero_literal(&prop.value)
                    }
                    ObjectPropertyKind::SpreadProperty(_) => false,
                })
        }
        Expression::ArrayExpression(arr) => arr
            .elements
            .iter()
            .any(|el| el.as_expression().is_some_and(is_numeric_zero_literal)),
        _ => false,
    }
}

fn is_numeric_zero_literal(expr: &Expression<'_>) -> bool {
    matches!(
        expr.without_parentheses(),
        Expression::NumericLiteral(n) if n.value == 0.0
    )
}

struct BugHuntVisitor<'a> {
    file_id: FileId,
    source: &'a str,
    line_index: &'a LineIndex,
    module_const_arrays: HashSet<String>,
    module_numeric_maps: HashSet<String>,
    check_sandbox_secret_file: bool,
    check_spawn_env_scrub: bool,
    in_exported_api: bool,
    in_exported_class: bool,
    func_depth: usize,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> BugHuntVisitor<'a> {
    fn is_suppressed(&self, range: TextRange, rule_id: &str) -> bool {
        let line = self.line_index.line_of(range.start);
        if is_jsts_line_suppressed(self.line_index.line_slice(self.source, line), rule_id) {
            return true;
        }
        if line > 1 {
            let prev = self.line_index.line_slice(self.source, line - 1);
            if prev.trim_start().starts_with("//") && is_jsts_line_suppressed(prev, rule_id) {
                return true;
            }
        }
        false
    }

    fn push_diag(
        &mut self,
        rule_id: &str,
        rule_name: &str,
        severity: Severity,
        range: TextRange,
        message: String,
    ) {
        if !self.is_suppressed(range, rule_id) {
            self.diagnostics.push(Diagnostic {
                rule_id: rule_id.to_string(),
                rule_name: rule_name.to_string(),
                severity,
                file_id: self.file_id,
                range,
                message,
                type_proof: None,
                fix: None,
            });
        }
    }

    fn analyze_program(&mut self, program: &Program<'a>) {
        // Rule 2 at module top-level: `const localOffset = new Date().getTimezoneOffset()`
        for stmt in &program.body {
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    self.check_static_tzoffset_var_decl(decl, true);
                }
                Statement::ExportDeclaration(exp) => {
                    if let Declaration::VariableDeclaration(decl) = &exp.declaration {
                        self.check_static_tzoffset_var_decl(decl.as_ref(), true);
                    }
                }
                _ => {}
            }
        }

        // Walk statements with export context tracking
        for stmt in &program.body {
            self.visit_top_level_stmt(stmt);
        }
    }

    fn visit_top_level_stmt(&mut self, stmt: &Statement<'a>) {
        match stmt {
            Statement::ExportDeclaration(exp) => match &exp.declaration {
                Declaration::FunctionDeclaration(f) => {
                    let prev = self.in_exported_api;
                    self.in_exported_api = true;
                    self.analyze_function_like(
                        f.id.as_ref().map(|i| i.name.as_str()),
                        &f.params,
                        f.body.as_deref().map(|b| b.statements.as_slice()),
                        false,
                        true,
                    );
                    self.in_exported_api = prev;
                }
                Declaration::ClassDeclaration(c) => {
                    let prev = self.in_exported_class;
                    self.in_exported_class = true;
                    self.visit_class_decl(c.as_ref());
                    self.in_exported_class = prev;
                }
                _ => walk::walk_statement(self, stmt),
            },
            Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    let prev = self.in_exported_api;
                    self.in_exported_api = true;
                    self.analyze_function_like(
                        f.id.as_ref().map(|i| i.name.as_str()),
                        &f.params,
                        f.body.as_deref().map(|b| b.statements.as_slice()),
                        false,
                        true,
                    );
                    self.in_exported_api = prev;
                }
                ExportDefaultDeclarationKind::ArrowFunctionExpression(f) => {
                    let prev = self.in_exported_api;
                    self.in_exported_api = true;
                    self.analyze_arrow(f, true);
                    self.in_exported_api = prev;
                }
                ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                    let prev = self.in_exported_class;
                    self.in_exported_class = true;
                    self.visit_class_decl(c.as_ref());
                    self.in_exported_class = prev;
                }
                _ => walk::walk_statement(self, stmt),
            },
            _ => self.visit_statement(stmt),
        }
    }

    fn visit_class_decl(&mut self, class: &Class<'a>) {
        for elem in &class.body.body {
            if let ClassElement::MethodDefinition(method) = elem {
                self.analyze_method(method);
            } else {
                walk::walk_class_element(self, elem);
            }
        }
    }

    fn analyze_method(&mut self, method: &MethodDefinition<'a>) {
        let name = property_key_name(&method.key);
        let is_ctor = method.kind == MethodDefinitionKind::Constructor;
        let is_static = method.r#static;

        // Rule 8: Domain constructor / static factory missing Number.isFinite / isNaN guard
        if (is_ctor || is_static)
            && let Some(body) = method.value.body.as_deref()
        {
            self.check_domain_ctor_finite(
                name.as_deref(),
                is_ctor,
                &method.value.params,
                &body.statements,
            );
        }

        let prev_exp = self.in_exported_api;
        self.in_exported_api =
            self.in_exported_class && name.as_deref().is_none_or(|n| !n.starts_with('_'));
        self.analyze_function_like(
            name.as_deref(),
            &method.value.params,
            method
                .value
                .body
                .as_deref()
                .map(|b| b.statements.as_slice()),
            false,
            false,
        );
        self.in_exported_api = prev_exp;
    }

    fn analyze_function_like(
        &mut self,
        name: Option<&str>,
        params: &FormalParameters<'a>,
        stmts: Option<&[Statement<'a>]>,
        _is_arrow: bool,
        is_plugin_factory_candidate: bool,
    ) {
        let Some(stmts) = stmts else {
            return;
        };

        self.func_depth += 1;
        let param_names = collect_param_names(params);

        // Rule 11 (Security): CFG Guard Dominance Bypass in validate*/authorize*/check*/verify*
        if let Some(fn_name) = name {
            self.check_cfg_guard_dominance(fn_name, stmts);
        }

        // Rule 12 (Security): Sandbox secret/key file written with 0o600/0o400 without denyRead
        self.check_sandbox_secret_file_in_stmts(stmts);

        // Rule 13 (Security): spawn/execFile without explicit scrubbed env in runner/CI/plugin code
        self.check_spawn_env_scrub_in_stmts(stmts);

        // Rule 2: Static timezone offset cached inside plugin/module factory
        if is_plugin_factory_candidate && stmts_contain_nested_function(stmts) {
            for stmt in stmts {
                if let Statement::VariableDeclaration(decl) = stmt {
                    self.check_static_tzoffset_var_decl(decl, false);
                }
            }
        }

        // Rule 3: Mutating caller-supplied parameter in place (.sort/.reverse/.splice or repeated .add/.subtract)
        self.check_mutate_arg_in_stmts(&param_names, stmts);

        // Rule 4: Math.floor on signed duration/offset division
        self.check_math_floor_signed_in_stmts(stmts);

        // Rule 5: Falsy zero map fallback (`map[k] || fallback`)
        self.check_falsy_zero_map_in_stmts(stmts);

        // Rule 6: Date.UTC / new Date(year, month, ...) without setUTCFullYear/setFullYear
        self.check_date_utc_century_in_stmts(stmts);

        // Rule 7: Returning module-level mutable const array directly from exported API
        if self.in_exported_api && !self.module_const_arrays.is_empty() {
            self.check_mutable_const_array_leak_in_stmts(stmts);
        }

        // Rule 9: Unrounded modulo (`x % N`) used in format / padStart / template literal
        self.check_unrounded_mod_format_in_stmts(stmts);

        // Rule 10: Array `.sort()` without a comparator function on non-string arrays
        self.check_sort_without_compare_in_stmts(stmts);

        // Rule 1: typeof x === "object" without null guard (block/else-if aware)
        self.check_typeof_null_in_stmts(stmts, &HashSet::new());

        // Recurse into nested functions/classes inside this body
        self.visit_nested_in_stmts(stmts);

        self.func_depth -= 1;
    }

    fn analyze_arrow(
        &mut self,
        arrow: &ArrowFunctionExpression<'a>,
        is_plugin_factory_candidate: bool,
    ) {
        match &arrow.body {
            ArrowFunctionBody::FunctionBody(body) => {
                self.analyze_function_like(
                    None,
                    &arrow.params,
                    Some(body.statements.as_slice()),
                    true,
                    is_plugin_factory_candidate,
                );
            }
            other => {
                if let Some(expr) = other.as_expression() {
                    // Do not flag pure boolean predicate arrows like `(target) => typeof target === "object"`.
                    if match_typeof_eq_object(expr).is_none() {
                        self.check_typeof_null_in_expr(expr, &HashSet::new());
                    }
                    let mut finder = NestedFuncWalker { parent: self };
                    finder.visit_expression(expr);
                }
            }
        }
    }

    fn visit_nested_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        // Walk only to find nested functions, arrow functions, and classes
        let mut finder = NestedFuncWalker { parent: self };
        for stmt in stmts {
            finder.visit_statement(stmt);
        }
    }

    // -------------------------------------------------------------------------
    // Rule 1: JSTS-TYPEOF-NULL-001
    // -------------------------------------------------------------------------
    fn check_typeof_null_in_stmts(
        &mut self,
        stmts: &[Statement<'a>],
        outer_non_null: &HashSet<String>,
    ) {
        let mut non_null = outer_non_null.clone();
        for stmt in stmts {
            match stmt {
                Statement::IfStatement(if_stmt) => {
                    self.check_typeof_null_in_if(if_stmt, &non_null);
                    // If this `if` checks `x == null` / `x === null` / `!x` and always exits (return/throw),
                    // then `x` is known non-null for subsequent statements in this block.
                    if block_always_exits(&if_stmt.consequent) {
                        collect_null_checked_vars(&if_stmt.test, &mut non_null);
                    }
                }
                Statement::BlockStatement(blk) => {
                    self.check_typeof_null_in_stmts(&blk.body, &non_null);
                }
                Statement::SwitchStatement(sw) => {
                    self.check_typeof_null_in_expr(&sw.discriminant, &non_null);
                    for case in &sw.cases {
                        self.check_typeof_null_in_stmts(&case.consequent, &non_null);
                    }
                }
                Statement::TryStatement(tr) => {
                    self.check_typeof_null_in_stmts(&tr.block.body, &non_null);
                    if let Some(h) = &tr.handler {
                        self.check_typeof_null_in_stmts(&h.body.body, &non_null);
                    }
                    if let Some(f) = &tr.finalizer {
                        self.check_typeof_null_in_stmts(&f.body, &non_null);
                    }
                }
                Statement::ForStatement(f) => {
                    self.check_typeof_null_in_stmt(&f.body, &non_null);
                }
                Statement::ForInStatement(f) => {
                    self.check_typeof_null_in_stmt(&f.body, &non_null);
                }
                Statement::ForOfStatement(f) => {
                    self.check_typeof_null_in_stmt(&f.body, &non_null);
                }
                Statement::WhileStatement(w) => {
                    self.check_typeof_null_in_expr(&w.test, &non_null);
                    self.check_typeof_null_in_stmt(&w.body, &non_null);
                }
                Statement::DoWhileStatement(w) => {
                    self.check_typeof_null_in_stmt(&w.body, &non_null);
                    self.check_typeof_null_in_expr(&w.test, &non_null);
                }
                Statement::VariableDeclaration(decl) => {
                    for d in &decl.declarations {
                        if let Some(init) = &d.init {
                            self.check_typeof_null_in_expr(init, &non_null);
                        }
                    }
                }
                Statement::ExpressionStatement(es) => {
                    self.check_typeof_null_in_expr(&es.expression, &non_null);
                }
                Statement::ReturnStatement(ret) => {
                    if let Some(arg) = &ret.argument {
                        self.check_typeof_null_in_expr(arg, &non_null);
                    }
                }
                _ => {}
            }
        }
    }

    fn check_typeof_null_in_stmt(&mut self, stmt: &Statement<'a>, non_null: &HashSet<String>) {
        match stmt {
            Statement::BlockStatement(blk) => self.check_typeof_null_in_stmts(&blk.body, non_null),
            other => self.check_typeof_null_in_stmts(std::slice::from_ref(other), non_null),
        }
    }

    fn check_typeof_null_in_if(&mut self, if_stmt: &IfStatement<'a>, non_null: &HashSet<String>) {
        self.check_typeof_null_in_expr(&if_stmt.test, non_null);
        self.check_typeof_null_in_stmt(&if_stmt.consequent, non_null);
        if let Some(alt) = &if_stmt.alternate {
            // In `else` / `else if`, any variable checked for null in `if_stmt.test` is now known non-null!
            let mut alt_non_null = non_null.clone();
            collect_null_checked_vars(&if_stmt.test, &mut alt_non_null);
            self.check_typeof_null_in_stmt(alt, &alt_non_null);
        }
    }

    fn check_typeof_null_in_expr(&mut self, expr: &Expression<'a>, non_null: &HashSet<String>) {
        match expr.without_parentheses() {
            Expression::LogicalExpression(log) if log.operator == LogicalOperator::And => {
                // Collect all conjuncts in `a && b && c`
                let mut parts = Vec::new();
                flatten_and_expr(expr, &mut parts);
                let mut guarded = non_null.clone();
                for part in &parts {
                    collect_truthy_or_non_null_vars(part, &mut guarded);
                    collect_optional_chained_vars(part, &mut guarded);
                }
                for part in &parts {
                    if let Some((var_name, span)) = match_typeof_eq_object(part) {
                        if !guarded.contains(&var_name) {
                            self.push_diag(
                                "JSTS-TYPEOF-NULL-001",
                                "typeof-object-null-guard",
                                Severity::Error,
                                TextRange::new(span.start, span.end),
                                format!(
                                    "`typeof {var_name} === \"object\"` matches `null`; add a `{var_name} !== null` (or `{var_name} &&`) guard."
                                ),
                            );
                        }
                    } else {
                        self.check_typeof_null_in_expr(part, &guarded);
                    }
                }
            }
            Expression::LogicalExpression(log) => {
                self.check_typeof_null_in_expr(&log.left, non_null);
                self.check_typeof_null_in_expr(&log.right, non_null);
            }
            Expression::BinaryExpression(_) => {
                if let Some((var_name, span)) = match_typeof_eq_object(expr)
                    && !non_null.contains(&var_name)
                {
                    self.push_diag(
                        "JSTS-TYPEOF-NULL-001",
                        "typeof-object-null-guard",
                        Severity::Error,
                        TextRange::new(span.start, span.end),
                        format!(
                            "`typeof {var_name} === \"object\"` matches `null`; add a `{var_name} !== null` (or `{var_name} &&`) guard."
                        ),
                    );
                }
            }
            Expression::ConditionalExpression(cond) => {
                // Skip flagging `typeof k === "object" ? ... : ...` when the consequent only uses `k`
                // in a null-safe position (e.g. computed object key `{ [k]: 0 }`) without dereferencing `k`.
                let mut test_non_null = non_null.clone();
                let mut test_typeof_vars = Vec::new();
                collect_typeof_object_vars(&cond.test, &mut test_typeof_vars);
                for var in test_typeof_vars {
                    if !expr_dangerously_uses_var(&cond.consequent, &var) {
                        test_non_null.insert(var);
                    }
                }
                self.check_typeof_null_in_expr(&cond.test, &test_non_null);
                self.check_typeof_null_in_expr(&cond.consequent, non_null);
                let mut alt_non_null = non_null.clone();
                collect_null_checked_vars(&cond.test, &mut alt_non_null);
                self.check_typeof_null_in_expr(&cond.alternate, &alt_non_null);
            }
            Expression::AssignmentExpression(assign) => {
                self.check_typeof_null_in_expr(&assign.right, non_null);
            }
            Expression::CallExpression(call) => {
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression() {
                        self.check_typeof_null_in_expr(e, non_null);
                    }
                }
            }
            Expression::ParenthesizedExpression(p) => {
                self.check_typeof_null_in_expr(&p.expression, non_null);
            }
            _ => {}
        }
    }

    // -------------------------------------------------------------------------
    // Rule 2: JSTS-STATIC-TZOFFSET-001
    // -------------------------------------------------------------------------
    fn check_static_tzoffset_var_decl(
        &mut self,
        decl: &VariableDeclaration<'a>,
        is_module_top: bool,
    ) {
        for d in &decl.declarations {
            let Some(init) = &d.init else {
                continue;
            };
            if is_zero_arg_date_get_timezone_offset(init) {
                let span = d.span();
                let scope_desc = if is_module_top {
                    "module top-level"
                } else {
                    "plugin/factory initialization"
                };
                self.push_diag(
                    "JSTS-STATIC-TZOFFSET-001",
                    "static-timezone-offset-cache",
                    Severity::Warning,
                    TextRange::new(span.start, span.end),
                    format!(
                        "Caching `(new Date()).getTimezoneOffset()` at {scope_desc} freezes the DST offset; compute `.getTimezoneOffset()` per target date instead."
                    ),
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // Rule 3: JSTS-MUTATE-ARG-001
    // -------------------------------------------------------------------------
    fn check_mutate_arg_in_stmts(&mut self, params: &HashSet<String>, stmts: &[Statement<'a>]) {
        if params.is_empty() {
            return;
        }
        let mut reassigned_to_fresh: HashSet<String> = HashSet::new();
        let mut accumulator_params: HashSet<String> = HashSet::new();
        let mut add_sub_calls: HashMap<String, Vec<TextRange>> = HashMap::new();
        let mut array_mutations: Vec<(String, &'static str, TextRange)> = Vec::new();

        struct MutateScanner<'b> {
            params: &'b HashSet<String>,
            reassigned_to_fresh: &'b mut HashSet<String>,
            accumulator_params: &'b mut HashSet<String>,
            add_sub_calls: &'b mut HashMap<String, Vec<TextRange>>,
            array_mutations: &'b mut Vec<(String, &'static str, TextRange)>,
        }

        impl<'a> Visit<'a> for MutateScanner<'_> {
            // Do not descend into nested functions (they have their own params/scope)
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_assignment_expression(&mut self, it: &AssignmentExpression<'a>) {
                if let oxc_ast::ast::AssignmentTarget::AssignmentTargetIdentifier(id) = &it.left {
                    let name = id.name.as_str();
                    if self.params.contains(name) {
                        self.reassigned_to_fresh.insert(name.to_string());
                    }
                }
                walk::walk_assignment_expression(self, it);
            }

            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                if let Expression::StaticMemberExpression(mem) = it.callee.without_parentheses()
                    && let Expression::Identifier(obj_id) = mem.object.without_parentheses()
                {
                    let obj_name = obj_id.name.as_str();
                    let method = mem.property.name.as_str();
                    if self.params.contains(obj_name)
                        && !self.reassigned_to_fresh.contains(obj_name)
                    {
                        let range = TextRange::new(it.span.start, it.span.end);
                        match method {
                            "push" | "pop" | "shift" | "unshift" => {
                                self.accumulator_params.insert(obj_name.to_string());
                            }
                            "sort" => {
                                self.array_mutations
                                    .push((obj_name.to_string(), "sort", range))
                            }
                            "reverse" => {
                                self.array_mutations
                                    .push((obj_name.to_string(), "reverse", range))
                            }
                            "splice" => {
                                self.array_mutations
                                    .push((obj_name.to_string(), "splice", range))
                            }
                            "add" | "subtract" => {
                                self.add_sub_calls
                                    .entry(obj_name.to_string())
                                    .or_default()
                                    .push(range);
                            }
                            _ => {}
                        }
                    }
                }
                walk::walk_call_expression(self, it);
            }
        }

        let mut scanner = MutateScanner {
            params,
            reassigned_to_fresh: &mut reassigned_to_fresh,
            accumulator_params: &mut accumulator_params,
            add_sub_calls: &mut add_sub_calls,
            array_mutations: &mut array_mutations,
        };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for (param, method, range) in array_mutations {
            if accumulator_params.contains(&param) {
                continue;
            }
            self.push_diag(
                "JSTS-MUTATE-ARG-001",
                "mutate-caller-argument",
                Severity::Warning,
                range,
                format!(
                    "Calling `.{method}()` directly on parameter `{param}` mutates the caller's array in place; clone first (e.g. `{param}.slice().{method}(...)`)."
                ),
            );
        }

        for (param, ranges) in add_sub_calls {
            if ranges.len() >= 2 {
                self.push_diag(
                    "JSTS-MUTATE-ARG-001",
                    "mutate-caller-argument",
                    Severity::Warning,
                    ranges[0],
                    format!(
                        "Parameter `{param}` has `.add()`/`.subtract()` called {} times without `.clone()`; if `{param}` is mutable, the first call corrupts subsequent calculations.",
                        ranges.len()
                    ),
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // Rule 4: JSTS-MATHFLOOR-SIGNED-001
    // -------------------------------------------------------------------------
    fn check_math_floor_signed_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        // Track local variables initialized with `Math.abs(...)` so we don't flag unsigned math.
        let mut abs_vars: HashSet<String> = HashSet::new();
        for stmt in stmts {
            if let Statement::VariableDeclaration(decl) = stmt {
                for d in &decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && let Some(init) = &d.init
                        && is_math_abs_call(init)
                    {
                        abs_vars.insert(id.name.as_str().to_string());
                    }
                }
            }
        }

        let mut hits: Vec<TextRange> = Vec::new();
        struct FloorScanner<'b> {
            abs_vars: &'b HashSet<String>,
            in_sign_split_ternary: bool,
            hits: &'b mut Vec<TextRange>,
        }

        impl<'a> Visit<'a> for FloorScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_conditional_expression(&mut self, it: &ConditionalExpression<'a>) {
                let is_sign_test = matches!(
                    it.test.without_parentheses(),
                    Expression::BinaryExpression(b)
                        if matches!(
                            b.operator,
                            BinaryOperator::LessThan
                                | BinaryOperator::LessEqualThan
                                | BinaryOperator::GreaterThan
                                | BinaryOperator::GreaterEqualThan
                        ) && (is_numeric_zero_literal(&b.left) || is_numeric_zero_literal(&b.right))
                );
                let prev = self.in_sign_split_ternary;
                if is_sign_test {
                    self.in_sign_split_ternary = true;
                }
                walk::walk_conditional_expression(self, it);
                self.in_sign_split_ternary = prev;
            }

            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                if !self.in_sign_split_ternary
                    && is_static_member_call(&it.callee, "Math", "floor")
                    && it.arguments.len() == 1
                    && let Some(arg) = it.arguments[0].as_expression()
                    && let Expression::BinaryExpression(bin) = arg.without_parentheses()
                    && bin.operator == BinaryOperator::Division
                {
                    let lhs = bin.left.without_parentheses();
                    let rhs = bin.right.without_parentheses();
                    let lhs_is_abs = is_math_abs_call(lhs)
                        || matches!(lhs, Expression::Identifier(id) if self.abs_vars.contains(id.name.as_str()));
                    let lhs_is_epoch_ts = is_epoch_timestamp_expr(lhs);
                    if !lhs_is_abs
                        && !lhs_is_epoch_ts
                        && (expr_mentions_duration_or_offset(lhs)
                            || expr_mentions_duration_unit(rhs))
                    {
                        self.hits.push(TextRange::new(it.span.start, it.span.end));
                    }
                }
                walk::walk_call_expression(self, it);
            }
        }

        let mut scanner = FloorScanner {
            abs_vars: &abs_vars,
            in_sign_split_ternary: false,
            hits: &mut hits,
        };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for range in hits {
            self.push_diag(
                "JSTS-MATHFLOOR-SIGNED-001",
                "math-floor-signed-division",
                Severity::Warning,
                range,
                "`Math.floor()` on signed duration/offset division rounds negative values away from zero; use `Math.trunc()`.".to_string(),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 5: JSTS-FALSY-ZERO-MAP-001
    // -------------------------------------------------------------------------
    fn check_falsy_zero_map_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        let mut local_numeric_maps = self.module_numeric_maps.clone();
        for stmt in stmts {
            if let Statement::VariableDeclaration(decl) = stmt {
                for d in &decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && let Some(init) = &d.init
                        && expr_is_numeric_zero_map(init)
                    {
                        local_numeric_maps.insert(id.name.as_str().to_string());
                    }
                }
            }
        }

        let mut hits: Vec<TextRange> = Vec::new();
        struct FalsyMapScanner<'b> {
            numeric_maps: &'b HashSet<String>,
            hits: &'b mut Vec<TextRange>,
        }

        impl<'a> Visit<'a> for FalsyMapScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_logical_expression(&mut self, it: &LogicalExpression<'a>) {
                if it.operator == LogicalOperator::Or
                    && !is_numeric_zero_literal(&it.right)
                    && let Expression::ComputedMemberExpression(mem) = it.left.without_parentheses()
                {
                    let obj = mem.object.without_parentheses();
                    let is_inline_numeric_map = match obj {
                        Expression::ObjectExpression(o) => {
                            !o.properties.is_empty()
                                && o.properties.iter().all(|p| match p {
                                    ObjectPropertyKind::ObjectProperty(prop) => {
                                        expr_looks_numeric(&prop.value)
                                    }
                                    ObjectPropertyKind::SpreadProperty(_) => false,
                                })
                        }
                        Expression::Identifier(id) => self.numeric_maps.contains(id.name.as_str()),
                        _ => false,
                    };
                    if is_inline_numeric_map {
                        self.hits.push(TextRange::new(it.span.start, it.span.end));
                    }
                }
                walk::walk_logical_expression(self, it);
            }
        }

        let mut scanner = FalsyMapScanner {
            numeric_maps: &local_numeric_maps,
            hits: &mut hits,
        };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for range in hits {
            self.push_diag(
                "JSTS-FALSY-ZERO-MAP-001",
                "falsy-zero-map-fallback",
                Severity::Warning,
                range,
                "Using `||` on a numeric lookup table silently discards `0` and substitutes the fallback; use `??` or an explicit `!== undefined` check.".to_string(),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 6: JSTS-DATE-UTC-CENTURY-TRAP-001
    // -------------------------------------------------------------------------
    fn check_date_utc_century_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        // If this function calls `.setUTCFullYear(...)` or `.setFullYear(...)`, it guards 0..99 years.
        if stmts_call_set_full_year(stmts) {
            return;
        }

        let mut hits: Vec<TextRange> = Vec::new();
        struct DateCenturyScanner<'b> {
            hits: &'b mut Vec<TextRange>,
        }

        impl<'a> Visit<'a> for DateCenturyScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                if is_static_member_call(&it.callee, "Date", "UTC")
                    && it.arguments.len() >= 2
                    && first_arg_can_be_two_digit_year(&it.arguments)
                {
                    self.hits.push(TextRange::new(it.span.start, it.span.end));
                }
                walk::walk_call_expression(self, it);
            }

            fn visit_new_expression(&mut self, it: &NewExpression<'a>) {
                if is_ident_expr(&it.callee, "Date")
                    && it.arguments.len() >= 2
                    && first_arg_can_be_two_digit_year(&it.arguments)
                {
                    self.hits.push(TextRange::new(it.span.start, it.span.end));
                }
                walk::walk_new_expression(self, it);
            }
        }

        let mut scanner = DateCenturyScanner { hits: &mut hits };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for range in hits {
            self.push_diag(
                "JSTS-DATE-UTC-CENTURY-TRAP-001",
                "date-utc-century-trap",
                Severity::Error,
                range,
                "`Date.UTC(year, ...)` / `new Date(year, ...)` silently maps years `0–99` to `1900–1999`; guard with `setUTCFullYear`/`setFullYear`.".to_string(),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 7: JSTS-MUTABLE-CONST-ARRAY-LEAK-001
    // -------------------------------------------------------------------------
    fn check_mutable_const_array_leak_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        let mut hits: Vec<(String, TextRange)> = Vec::new();
        struct ArrayLeakScanner<'b> {
            const_arrays: &'b HashSet<String>,
            hits: &'b mut Vec<(String, TextRange)>,
        }

        impl<'a> Visit<'a> for ArrayLeakScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
                if let Some(arg) = &it.argument
                    && let Expression::Identifier(id) = arg.without_parentheses()
                    && self.const_arrays.contains(id.name.as_str())
                {
                    self.hits.push((
                        id.name.as_str().to_string(),
                        TextRange::new(it.span.start, it.span.end),
                    ));
                }
                walk::walk_return_statement(self, it);
            }
        }

        let mut scanner = ArrayLeakScanner {
            const_arrays: &self.module_const_arrays,
            hits: &mut hits,
        };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for (arr_name, range) in hits {
            self.push_diag(
                "JSTS-MUTABLE-CONST-ARRAY-LEAK-001",
                "mutable-const-array-leak",
                Severity::Warning,
                range,
                format!(
                    "Returning module-level `const` array `{arr_name}` directly leaks mutable shared state; return `{arr_name}.slice()` or freeze `{arr_name}`."
                ),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 8: JSTS-DOMAIN-CTOR-FINITE-001
    // -------------------------------------------------------------------------
    fn check_domain_ctor_finite(
        &mut self,
        method_name: Option<&str>,
        is_ctor: bool,
        params: &FormalParameters<'a>,
        stmts: &[Statement<'a>],
    ) {
        let is_numeric_factory = is_ctor
            || matches!(
                method_name,
                Some(
                    "fromMillis"
                        | "fromSeconds"
                        | "fromUnix"
                        | "fromTimestamp"
                        | "instance"
                        | "fromNumber"
                )
            );
        if !is_numeric_factory {
            return;
        }

        // Find numeric-domain formal parameters
        let Some(first_param) = params.items.first() else {
            return;
        };
        let BindingPattern::BindingIdentifier(id) = &first_param.pattern else {
            return;
        };
        let param_name = id.name.as_str();
        let is_domain_numeric_param = matches!(
            param_name,
            "milliseconds"
                | "millis"
                | "seconds"
                | "secs"
                | "offset"
                | "timestamp"
                | "unix"
                | "epoch"
        );
        if !is_domain_numeric_param {
            return;
        }

        // Check if body already guards finiteness/NaN
        if stmts_guard_finite_or_nan(stmts) {
            return;
        }

        let span = first_param.span();
        let label = method_name.unwrap_or("constructor");
        self.push_diag(
            "JSTS-DOMAIN-CTOR-FINITE-001",
            "domain-ctor-missing-finite-guard",
            Severity::Warning,
            TextRange::new(span.start, span.end),
            format!(
                "`{label}({param_name})` accepts numeric input without a `Number.isFinite({param_name})` / `Number.isNaN({param_name})` guard."
            ),
        );
    }

    // -------------------------------------------------------------------------
    // Rule 9: JSTS-UNROUNDED-MOD-FORMAT-001
    // -------------------------------------------------------------------------
    fn check_unrounded_mod_format_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        // Track local variables initialized from an unrounded `%` (e.g. `minutes = Math.abs(offset % 60)`)
        let mut unrounded_mod_vars: HashMap<String, TextRange> = HashMap::new();
        for stmt in stmts {
            if let Statement::VariableDeclaration(decl) = stmt {
                for d in &decl.declarations {
                    if let BindingPattern::BindingIdentifier(id) = &d.id
                        && let Some(init) = &d.init
                        && is_unrounded_modulo_expr(init)
                    {
                        unrounded_mod_vars.insert(
                            id.name.as_str().to_string(),
                            TextRange::new(d.span().start, d.span().end),
                        );
                    }
                }
            }
        }

        let mut reported: HashSet<String> = HashSet::new();
        let mut direct_hits: Vec<TextRange> = Vec::new();

        struct FormatModScanner<'b> {
            unrounded_mod_vars: &'b HashMap<String, TextRange>,
            reported: &'b mut HashSet<String>,
            direct_hits: &'b mut Vec<TextRange>,
        }

        impl<'a> Visit<'a> for FormatModScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                let is_format_call = match it.callee.without_parentheses() {
                    Expression::Identifier(id) => matches!(
                        id.name.as_str(),
                        "padStart" | "pad" | "zeroPad" | "String" | "format"
                    ),
                    Expression::StaticMemberExpression(mem) => {
                        matches!(
                            mem.property.name.as_str(),
                            "padStart" | "toString" | "toFixed"
                        )
                    }
                    _ => false,
                };
                if is_format_call {
                    for arg in &it.arguments {
                        if let Some(expr) = arg.as_expression() {
                            if let Expression::Identifier(id) = expr.without_parentheses()
                                && self.unrounded_mod_vars.contains_key(id.name.as_str())
                            {
                                self.reported.insert(id.name.as_str().to_string());
                            } else if is_unrounded_modulo_expr(expr) {
                                self.direct_hits
                                    .push(TextRange::new(expr.span().start, expr.span().end));
                            }
                        }
                    }
                }
                walk::walk_call_expression(self, it);
            }

            fn visit_template_literal(&mut self, it: &TemplateLiteral<'a>) {
                for expr in &it.expressions {
                    if let Expression::Identifier(id) = expr.without_parentheses()
                        && self.unrounded_mod_vars.contains_key(id.name.as_str())
                    {
                        self.reported.insert(id.name.as_str().to_string());
                    } else if is_unrounded_modulo_expr(expr) {
                        self.direct_hits
                            .push(TextRange::new(expr.span().start, expr.span().end));
                    }
                }
                walk::walk_template_literal(self, it);
            }
        }

        let mut scanner = FormatModScanner {
            unrounded_mod_vars: &unrounded_mod_vars,
            reported: &mut reported,
            direct_hits: &mut direct_hits,
        };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        let mut var_hits: Vec<TextRange> = reported
            .into_iter()
            .filter_map(|name| unrounded_mod_vars.get(&name).copied())
            .collect();
        var_hits.sort_by_key(|r| r.start.0);

        for range in var_hits.into_iter().chain(direct_hits) {
            self.push_diag(
                "JSTS-UNROUNDED-MOD-FORMAT-001",
                "unrounded-modulo-in-format",
                Severity::Warning,
                range,
                "Formatting an unrounded modulo (`%`) result can emit floating-point artifacts for fractional inputs; round/truncate before formatting.".to_string(),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 11 (Security): JSTS-SEC-CFG-GUARD-DOMINANCE-001
    // -------------------------------------------------------------------------
    fn check_cfg_guard_dominance(&mut self, fn_name: &str, stmts: &[Statement<'a>]) {
        let lower = fn_name.to_ascii_lowercase();
        let is_validator = lower.starts_with("validate")
            || lower.starts_with("authorize")
            || lower.starts_with("verify")
            || lower.starts_with("check")
            || lower.starts_with("assert");
        if !is_validator {
            return;
        }

        // Count `if (...) { ... throw ... }` guards inside a statement list (without crossing nested functions).
        fn count_if_throw_guards(stmts: &[Statement<'_>]) -> usize {
            struct IfThrowCounter {
                in_if: bool,
                count: usize,
            }
            impl<'a> Visit<'a> for IfThrowCounter {
                fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
                fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
                fn visit_if_statement(&mut self, it: &IfStatement<'a>) {
                    let prev = self.in_if;
                    self.in_if = true;
                    walk::walk_if_statement(self, it);
                    self.in_if = prev;
                }
                fn visit_throw_statement(&mut self, _it: &oxc_ast::ast::ThrowStatement<'a>) {
                    if self.in_if {
                        self.count += 1;
                    }
                }
            }
            let mut counter = IfThrowCounter {
                in_if: false,
                count: 0,
            };
            for s in stmts {
                counter.visit_statement(s);
            }
            counter.count
        }

        // Collect all `return` statements inside a catch handler without crossing nested functions.
        fn collect_catch_returns(stmts: &[Statement<'_>], out: &mut Vec<TextRange>) {
            struct CatchReturnCollector<'b> {
                out: &'b mut Vec<TextRange>,
            }
            impl<'a> Visit<'a> for CatchReturnCollector<'_> {
                fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
                fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
                fn visit_return_statement(&mut self, it: &ReturnStatement<'a>) {
                    self.out.push(TextRange::new(it.span.start, it.span.end));
                }
            }
            let mut collector = CatchReturnCollector { out };
            for s in stmts {
                collector.visit_statement(s);
            }
        }

        let mut hits: Vec<TextRange> = Vec::new();
        for (idx, stmt) in stmts.iter().enumerate() {
            let Statement::TryStatement(try_stmt) = stmt else {
                continue;
            };
            let Some(handler) = &try_stmt.handler else {
                continue;
            };
            let trailing_guards = count_if_throw_guards(&stmts[idx + 1..]);
            if trailing_guards == 0 {
                continue;
            }
            let catch_guards = count_if_throw_guards(&handler.body.body);
            if trailing_guards <= catch_guards {
                continue;
            }
            collect_catch_returns(&handler.body.body, &mut hits);
        }

        for range in hits {
            self.push_diag(
                "JSTS-SEC-CFG-GUARD-DOMINANCE-001",
                "cfg-guard-dominance-bypass",
                Severity::Error,
                range,
                format!(
                    "Early `return` inside `catch` in `{fn_name}` bypasses trailing `if (...) throw` security guard(s); assign the fallback value and let execution flow through all post-try guards."
                ),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 12 (Security): JSTS-SEC-SANDBOX-SECRET-FILE-001
    // -------------------------------------------------------------------------
    fn check_sandbox_secret_file_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        if !self.check_sandbox_secret_file {
            return;
        }

        fn expr_looks_like_secret_path(expr: &Expression<'_>) -> bool {
            let check = |s: &str| {
                let l = s.to_ascii_lowercase();
                l.contains("key")
                    || l.contains("secret")
                    || l.contains("token")
                    || l.contains("cred")
                    || l.contains("private")
                    || l.ends_with(".pem")
            };
            match expr.without_parentheses() {
                Expression::Identifier(id) => check(id.name.as_str()),
                Expression::StringLiteral(s) => s.value.as_str().is_some_and(check),
                Expression::StaticMemberExpression(m) => check(m.property.name.as_str()),
                _ => false,
            }
        }

        fn options_has_owner_only_mode(expr: &Expression<'_>) -> bool {
            let Expression::ObjectExpression(obj) = expr.without_parentheses() else {
                return false;
            };
            for prop in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p) = prop
                    && property_key_name(&p.key).as_deref() == Some("mode")
                    && let Expression::NumericLiteral(num) = p.value.without_parentheses()
                    && (num.value == 384.0 || num.value == 256.0)
                {
                    return true;
                }
            }
            false
        }

        struct SecretFileScanner<'b> {
            hits: &'b mut Vec<TextRange>,
        }
        impl<'a> Visit<'a> for SecretFileScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                let is_write = match it.callee.without_parentheses() {
                    Expression::Identifier(id) => {
                        matches!(id.name.as_str(), "writeFileSync" | "writeFile")
                    }
                    Expression::StaticMemberExpression(m) => {
                        matches!(m.property.name.as_str(), "writeFileSync" | "writeFile")
                    }
                    _ => false,
                };
                if is_write
                    && it.arguments.len() >= 3
                    && let Some(arg0) = it.arguments[0].as_expression()
                    && let Some(arg2) = it.arguments[2].as_expression()
                    && expr_looks_like_secret_path(arg0)
                    && options_has_owner_only_mode(arg2)
                {
                    self.hits.push(TextRange::new(it.span.start, it.span.end));
                }
                walk::walk_call_expression(self, it);
            }
        }

        let mut hits: Vec<TextRange> = Vec::new();
        let mut scanner = SecretFileScanner { hits: &mut hits };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for range in hits {
            self.push_diag(
                "JSTS-SEC-SANDBOX-SECRET-FILE-001",
                "sandbox-secret-file-exposure",
                Severity::Error,
                range,
                "Writing a secret/private-key file with POSIX `0o600`/`0o400` provides zero isolation against same-UID sandboxed children; keep ephemeral keys in memory or add the path to `denyRead` / `credentialDenyOnly`.".to_string(),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 13 (Security): JSTS-SEC-SPAWN-ENV-SCRUB-001
    // -------------------------------------------------------------------------
    fn check_spawn_env_scrub_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        if !self.check_spawn_env_scrub {
            return;
        }

        fn options_missing_explicit_env(expr: &Expression<'_>) -> bool {
            let Expression::ObjectExpression(obj) = expr.without_parentheses() else {
                return false;
            };
            for prop in &obj.properties {
                match prop {
                    ObjectPropertyKind::SpreadProperty(_) => return false,
                    ObjectPropertyKind::ObjectProperty(p) => {
                        if property_key_name(&p.key).as_deref() == Some("env") {
                            return false;
                        }
                    }
                }
            }
            true
        }

        struct SpawnEnvScanner<'b> {
            hits: &'b mut Vec<TextRange>,
        }
        impl<'a> Visit<'a> for SpawnEnvScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                let is_spawn = match it.callee.without_parentheses() {
                    Expression::Identifier(id) => {
                        matches!(
                            id.name.as_str(),
                            "spawn" | "spawnSync" | "execFile" | "execFileSync"
                        )
                    }
                    Expression::StaticMemberExpression(m) => {
                        matches!(
                            m.property.name.as_str(),
                            "spawn" | "spawnSync" | "execFile" | "execFileSync"
                        )
                    }
                    _ => false,
                };
                if is_spawn
                    && it.arguments.len() >= 3
                    && let Some(opts) = it.arguments[2].as_expression()
                    && options_missing_explicit_env(opts)
                {
                    self.hits.push(TextRange::new(it.span.start, it.span.end));
                }
                walk::walk_call_expression(self, it);
            }
        }

        let mut hits: Vec<TextRange> = Vec::new();
        let mut scanner = SpawnEnvScanner { hits: &mut hits };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for range in hits {
            self.push_diag(
                "JSTS-SEC-SPAWN-ENV-SCRUB-001",
                "spawn-unscrubbed-env",
                Severity::Warning,
                range,
                "Child process spawned without an explicit `env` object inherits full `process.env` (including CI tokens and workflow secrets); pass a scrubbed `env` object explicitly.".to_string(),
            );
        }
    }

    // -------------------------------------------------------------------------
    // Rule 10: JSTS-SORT-NO-COMPARE-001
    // -------------------------------------------------------------------------
    fn check_sort_without_compare_in_stmts(&mut self, stmts: &[Statement<'a>]) {
        let mut hits: Vec<TextRange> = Vec::new();
        struct SortScanner<'b> {
            hits: &'b mut Vec<TextRange>,
        }

        impl<'a> Visit<'a> for SortScanner<'_> {
            fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
            fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

            fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
                if it.arguments.is_empty()
                    && let Expression::StaticMemberExpression(mem) = it.callee.without_parentheses()
                    && mem.property.name.as_str() == "sort"
                    && expr_is_likely_non_string_array(&mem.object)
                {
                    self.hits.push(TextRange::new(it.span.start, it.span.end));
                }
                walk::walk_call_expression(self, it);
            }
        }

        let mut scanner = SortScanner { hits: &mut hits };
        for stmt in stmts {
            scanner.visit_statement(stmt);
        }

        for range in hits {
            self.push_diag(
                "JSTS-SORT-NO-COMPARE-001",
                "array-sort-without-compare",
                Severity::Warning,
                range,
                "Calling `.sort()` without a comparator sorts elements lexicographically as strings; pass an explicit compare function `(a, b) => ...`.".to_string(),
            );
        }
    }
}

impl<'a> Visit<'a> for BugHuntVisitor<'a> {
    fn visit_function(&mut self, it: &Function<'a>, _flags: ScopeFlags) {
        self.analyze_function_like(
            it.id.as_ref().map(|i| i.name.as_str()),
            &it.params,
            it.body.as_deref().map(|b| b.statements.as_slice()),
            false,
            false,
        );
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        self.analyze_arrow(it, false);
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        self.visit_class_decl(it);
    }
}

struct NestedFuncWalker<'a, 'b> {
    parent: &'b mut BugHuntVisitor<'a>,
}

impl<'a> Visit<'a> for NestedFuncWalker<'a, '_> {
    fn visit_function(&mut self, it: &Function<'a>, _flags: ScopeFlags) {
        let prev = self.parent.in_exported_api;
        self.parent.in_exported_api = false;
        self.parent.analyze_function_like(
            it.id.as_ref().map(|i| i.name.as_str()),
            &it.params,
            it.body.as_deref().map(|b| b.statements.as_slice()),
            false,
            false,
        );
        self.parent.in_exported_api = prev;
    }

    fn visit_arrow_function_expression(&mut self, it: &ArrowFunctionExpression<'a>) {
        let prev = self.parent.in_exported_api;
        self.parent.in_exported_api = false;
        self.parent.analyze_arrow(it, false);
        self.parent.in_exported_api = prev;
    }

    fn visit_class(&mut self, it: &Class<'a>) {
        let prev = self.parent.in_exported_class;
        self.parent.in_exported_class = false;
        self.parent.visit_class_decl(it);
        self.parent.in_exported_class = prev;
    }
}

// =============================================================================
// AST Helper Functions
// =============================================================================

fn property_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.as_str().to_string()),
        PropertyKey::StringLiteral(lit) => Some(lit.value.as_str()?.to_string()),
        _ => None,
    }
}

fn collect_param_names(params: &FormalParameters<'_>) -> HashSet<String> {
    let mut names = HashSet::new();
    for item in &params.items {
        if let BindingPattern::BindingIdentifier(id) = &item.pattern {
            names.insert(id.name.as_str().to_string());
        }
    }
    names
}

fn stmts_contain_nested_function(stmts: &[Statement<'_>]) -> bool {
    struct HasNested(bool);
    impl<'a> Visit<'a> for HasNested {
        fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {
            self.0 = true;
        }
        fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {
            self.0 = true;
        }
    }
    let mut v = HasNested(false);
    for stmt in stmts {
        v.visit_statement(stmt);
        if v.0 {
            return true;
        }
    }
    false
}

fn is_zero_arg_date_get_timezone_offset(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::UnaryExpression(u) => is_zero_arg_date_get_timezone_offset(&u.argument),
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = call.callee.without_parentheses()
                && mem.property.name.as_str() == "getTimezoneOffset"
                && let Expression::NewExpression(new_e) = mem.object.without_parentheses()
                && is_ident_expr(&new_e.callee, "Date")
                && new_e.arguments.is_empty()
            {
                return true;
            }
            false
        }
        _ => false,
    }
}

fn flatten_and_expr<'a, 'b>(expr: &'b Expression<'a>, out: &mut Vec<&'b Expression<'a>>) {
    match expr.without_parentheses() {
        Expression::LogicalExpression(log) if log.operator == LogicalOperator::And => {
            flatten_and_expr(&log.left, out);
            flatten_and_expr(&log.right, out);
        }
        other => out.push(other),
    }
}

fn match_typeof_eq_object(expr: &Expression<'_>) -> Option<(String, oxc_span::Span)> {
    let Expression::BinaryExpression(bin) = expr.without_parentheses() else {
        return None;
    };
    if !matches!(
        bin.operator,
        BinaryOperator::StrictEquality | BinaryOperator::Equality
    ) {
        return None;
    }
    if let Some(var) = extract_typeof_ident(&bin.left)
        && extract_string_literal(&bin.right) == Some("object")
    {
        return Some((var, bin.span));
    }
    if let Some(var) = extract_typeof_ident(&bin.right)
        && extract_string_literal(&bin.left) == Some("object")
    {
        return Some((var, bin.span));
    }
    None
}

fn extract_typeof_ident(expr: &Expression<'_>) -> Option<String> {
    if let Expression::UnaryExpression(u) = expr.without_parentheses()
        && u.operator == UnaryOperator::Typeof
        && let Expression::Identifier(id) = u.argument.without_parentheses()
    {
        return Some(id.name.as_str().to_string());
    }
    None
}

/// Collects variables guaranteed non-null by a truthy conjunct in `a && b`
/// (e.g. `x`, `!!x`, `Boolean(x)`, `x !== null`, `x != null`).
fn collect_truthy_or_non_null_vars(expr: &Expression<'_>, out: &mut HashSet<String>) {
    match expr.without_parentheses() {
        Expression::Identifier(id) => {
            out.insert(id.name.as_str().to_string());
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            if let Expression::UnaryExpression(inner) = u.argument.without_parentheses()
                && inner.operator == UnaryOperator::LogicalNot
                && let Expression::Identifier(id) = inner.argument.without_parentheses()
            {
                out.insert(id.name.as_str().to_string());
            }
        }
        Expression::CallExpression(call)
            if is_ident_expr(&call.callee, "Boolean") && call.arguments.len() == 1 =>
        {
            if let Some(Expression::Identifier(id)) = call.arguments[0]
                .as_expression()
                .map(Expression::without_parentheses)
            {
                out.insert(id.name.as_str().to_string());
            }
        }
        Expression::BinaryExpression(bin)
            if matches!(
                bin.operator,
                BinaryOperator::StrictInequality | BinaryOperator::Inequality
            ) =>
        {
            if matches!(bin.right.without_parentheses(), Expression::NullLiteral(_))
                && let Expression::Identifier(id) = bin.left.without_parentheses()
            {
                out.insert(id.name.as_str().to_string());
            } else if matches!(bin.left.without_parentheses(), Expression::NullLiteral(_))
                && let Expression::Identifier(id) = bin.right.without_parentheses()
            {
                out.insert(id.name.as_str().to_string());
            }
        }
        _ => {}
    }
}

/// Collects variables guarded by optional chaining in a conjunct (e.g. `x?.prop`, `x?.[k]`, `x?.()`).
fn collect_optional_chained_vars(expr: &Expression<'_>, out: &mut HashSet<String>) {
    struct OptChainFinder<'b>(&'b mut HashSet<String>);
    impl<'a> Visit<'a> for OptChainFinder<'_> {
        fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
        fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
        fn visit_chain_expression(&mut self, it: &oxc_ast::ast::ChainExpression<'a>) {
            if let Some(root) = chain_element_optional_root(&it.expression) {
                self.0.insert(root);
            }
            walk::walk_chain_expression(self, it);
        }
    }
    OptChainFinder(out).visit_expression(expr);
}

fn chain_element_optional_root(elem: &oxc_ast::ast::ChainElement<'_>) -> Option<String> {
    match elem {
        oxc_ast::ast::ChainElement::StaticMemberExpression(m) => {
            if m.optional
                && let Expression::Identifier(id) = m.object.without_parentheses()
            {
                return Some(id.name.as_str().to_string());
            }
            expr_optional_root(&m.object)
        }
        oxc_ast::ast::ChainElement::ComputedMemberExpression(m) => {
            if m.optional
                && let Expression::Identifier(id) = m.object.without_parentheses()
            {
                return Some(id.name.as_str().to_string());
            }
            expr_optional_root(&m.object)
        }
        oxc_ast::ast::ChainElement::CallExpression(c) => {
            if c.optional
                && let Expression::Identifier(id) = c.callee.without_parentheses()
            {
                return Some(id.name.as_str().to_string());
            }
            expr_optional_root(&c.callee)
        }
        _ => None,
    }
}

fn expr_optional_root(expr: &Expression<'_>) -> Option<String> {
    match expr.without_parentheses() {
        Expression::StaticMemberExpression(m) => {
            if m.optional
                && let Expression::Identifier(id) = m.object.without_parentheses()
            {
                return Some(id.name.as_str().to_string());
            }
            expr_optional_root(&m.object)
        }
        Expression::ComputedMemberExpression(m) => {
            if m.optional
                && let Expression::Identifier(id) = m.object.without_parentheses()
            {
                return Some(id.name.as_str().to_string());
            }
            expr_optional_root(&m.object)
        }
        Expression::CallExpression(c) => {
            if c.optional
                && let Expression::Identifier(id) = c.callee.without_parentheses()
            {
                return Some(id.name.as_str().to_string());
            }
            expr_optional_root(&c.callee)
        }
        _ => None,
    }
}

fn collect_typeof_object_vars(expr: &Expression<'_>, out: &mut Vec<String>) {
    match expr.without_parentheses() {
        Expression::LogicalExpression(log) => {
            collect_typeof_object_vars(&log.left, out);
            collect_typeof_object_vars(&log.right, out);
        }
        other => {
            if let Some((var, _)) = match_typeof_eq_object(other) {
                out.push(var);
            }
        }
    }
}

/// Returns `true` if `expr` dereferences `var`, passes `var` as a call argument, spreads `var`,
/// or evaluates directly to `var` (e.g. `? var : {}`). Returns `false` when `var` is only used
/// in null-safe positions such as a computed property key `{ [var]: 0 }`.
fn expr_dangerously_uses_var(expr: &Expression<'_>, var: &str) -> bool {
    if is_ident_expr(expr, var) {
        return true;
    }
    let mut dangerous = false;
    struct DangerCheck<'b> {
        var: &'b str,
        dangerous: &'b mut bool,
    }
    impl<'a> Visit<'a> for DangerCheck<'_> {
        fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
        fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}

        fn visit_static_member_expression(
            &mut self,
            it: &oxc_ast::ast::StaticMemberExpression<'a>,
        ) {
            if !it.optional && is_ident_expr(&it.object, self.var) {
                *self.dangerous = true;
                return;
            }
            walk::walk_static_member_expression(self, it);
        }

        fn visit_computed_member_expression(
            &mut self,
            it: &oxc_ast::ast::ComputedMemberExpression<'a>,
        ) {
            if !it.optional && is_ident_expr(&it.object, self.var) {
                *self.dangerous = true;
                return;
            }
            walk::walk_computed_member_expression(self, it);
        }

        fn visit_spread_element(&mut self, it: &oxc_ast::ast::SpreadElement<'a>) {
            if is_ident_expr(&it.argument, self.var) {
                *self.dangerous = true;
                return;
            }
            walk::walk_spread_element(self, it);
        }

        fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
            for arg in &it.arguments {
                if let Some(e) = arg.as_expression()
                    && is_ident_expr(e, self.var)
                {
                    *self.dangerous = true;
                    return;
                }
            }
            walk::walk_call_expression(self, it);
        }
    }
    DangerCheck {
        var,
        dangerous: &mut dangerous,
    }
    .visit_expression(expr);
    dangerous
}

/// Returns `true` when `expr` is evidently a non-string array (numeric literal array,
/// date/time/numeric identifier, or `.map(...)/.filter(...)` chain over non-string values),
/// so `.sort()` without a comparator will produce wrong lexicographical order without causing
/// FPs on untyped `string[]` variables.
fn expr_is_likely_non_string_array(expr: &Expression<'_>) -> bool {
    if expr_is_known_string_array(expr) {
        return false;
    }
    match expr.without_parentheses() {
        Expression::ArrayExpression(arr) => {
            !arr.elements.is_empty()
                && arr.elements.iter().any(|el| {
                    el.as_expression().is_some_and(|e| {
                        matches!(e.without_parentheses(), Expression::NumericLiteral(_))
                    })
                })
        }
        Expression::Identifier(id) => {
            let low = id.name.as_str().to_ascii_lowercase();
            matches!(
                low.as_str(),
                "dates"
                    | "datetimes"
                    | "timestamps"
                    | "millis"
                    | "numbers"
                    | "nums"
                    | "ints"
                    | "floats"
                    | "offsets"
                    | "durations"
                    | "intervals"
            )
        }
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = call.callee.without_parentheses() {
                match mem.property.name.as_str() {
                    "filter" | "slice" | "concat" => expr_is_likely_non_string_array(&mem.object),
                    "map" => {
                        let maps_to_string = call
                            .arguments
                            .first()
                            .and_then(Argument::as_expression)
                            .is_some_and(|arg| is_ident_expr(arg, "String"));
                        !maps_to_string
                            && (expr_is_likely_non_string_array(&mem.object)
                                || call
                                    .arguments
                                    .first()
                                    .and_then(Argument::as_expression)
                                    .is_some_and(|arg| {
                                        is_ident_expr(arg, "Number")
                                            || is_ident_expr(arg, "parseInt")
                                            || is_ident_expr(arg, "parseFloat")
                                    }))
                    }
                    _ => false,
                }
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Returns `true` when `expr` is a known string-array producer (where lexicographical `.sort()` is intended).
fn expr_is_known_string_array(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::CallExpression(call) => {
            if is_static_member_call(&call.callee, "Object", "keys")
                || is_static_member_call(&call.callee, "Object", "getOwnPropertyNames")
            {
                return true;
            }
            if let Expression::StaticMemberExpression(mem) = call.callee.without_parentheses() {
                let m = mem.property.name.as_str();
                if m == "split" {
                    return true;
                }
                if matches!(m, "slice" | "filter" | "concat") {
                    return expr_is_known_string_array(&mem.object);
                }
            }
            false
        }
        Expression::Identifier(id) => {
            let low = id.name.as_str().to_ascii_lowercase();
            low.contains("key")
                || low.contains("name")
                || low.contains("str")
                || low.contains("word")
                || low.contains("label")
                || low.contains("tag")
        }
        Expression::ArrayExpression(arr) => {
            !arr.elements.is_empty()
                && arr.elements.iter().all(|el| {
                    el.as_expression().is_some_and(|e| {
                        matches!(e.without_parentheses(), Expression::StringLiteral(_))
                    })
                })
        }
        _ => false,
    }
}

/// Collects variables checked for null in an `if (test)` condition (e.g. `!x`, `x === null`,
/// `x == null`, `isNull(x)`, or `a || x === null`) so the `else` branch or post-early-return
/// statements know `x` is non-null.
fn collect_null_checked_vars(expr: &Expression<'_>, out: &mut HashSet<String>) {
    match expr.without_parentheses() {
        Expression::LogicalExpression(log) if log.operator == LogicalOperator::Or => {
            collect_null_checked_vars(&log.left, out);
            collect_null_checked_vars(&log.right, out);
        }
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            if let Expression::Identifier(id) = u.argument.without_parentheses() {
                out.insert(id.name.as_str().to_string());
            }
        }
        Expression::BinaryExpression(bin)
            if matches!(
                bin.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            ) =>
        {
            if matches!(bin.right.without_parentheses(), Expression::NullLiteral(_))
                && let Expression::Identifier(id) = bin.left.without_parentheses()
            {
                out.insert(id.name.as_str().to_string());
            } else if matches!(bin.left.without_parentheses(), Expression::NullLiteral(_))
                && let Expression::Identifier(id) = bin.right.without_parentheses()
            {
                out.insert(id.name.as_str().to_string());
            }
        }
        _ => {}
    }
}

fn block_always_exits(stmt: &Statement<'_>) -> bool {
    match stmt {
        Statement::ReturnStatement(_) | Statement::ThrowStatement(_) => true,
        Statement::BlockStatement(blk) => blk.body.last().is_some_and(block_always_exits),
        _ => false,
    }
}

fn is_math_abs_call(expr: &Expression<'_>) -> bool {
    matches!(
        expr.without_parentheses(),
        Expression::CallExpression(c) if is_static_member_call(&c.callee, "Math", "abs")
    )
}

fn is_epoch_timestamp_expr(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::CallExpression(call) => {
            if let Expression::StaticMemberExpression(mem) = call.callee.without_parentheses() {
                matches!(mem.property.name.as_str(), "valueOf" | "getTime" | "now")
            } else {
                false
            }
        }
        Expression::StaticMemberExpression(mem) => {
            matches!(mem.property.name.as_str(), "ts" | "timestamp" | "epoch")
        }
        _ => false,
    }
}

fn expr_mentions_duration_or_offset(expr: &Expression<'_>) -> bool {
    let mut found = false;
    struct DurCheck<'b>(&'b mut bool);
    impl<'a> Visit<'a> for DurCheck<'_> {
        fn visit_identifier_reference(&mut self, it: &oxc_ast::ast::IdentifierReference<'a>) {
            let low = it.name.as_str().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "ms" | "$ms" | "millis" | "milliseconds" | "duration" | "offset" | "diff" | "delta"
            ) {
                *self.0 = true;
            }
        }
    }
    DurCheck(&mut found).visit_expression(expr);
    found
}

fn expr_mentions_duration_unit(expr: &Expression<'_>) -> bool {
    let mut found = false;
    struct UnitCheck<'b>(&'b mut bool);
    impl<'a> Visit<'a> for UnitCheck<'_> {
        fn visit_identifier_reference(&mut self, it: &oxc_ast::ast::IdentifierReference<'a>) {
            let name = it.name.as_str();
            if name.starts_with("MILLISECONDS_A_")
                || name.starts_with("SECONDS_A_")
                || name.starts_with("MINUTES_A_")
                || name.eq_ignore_ascii_case("unitToMS")
                || name.eq_ignore_ascii_case("msPerUnit")
            {
                *self.0 = true;
            }
        }
    }
    UnitCheck(&mut found).visit_expression(expr);
    found
}

fn expr_looks_numeric(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::NumericLiteral(_) => true,
        Expression::BinaryExpression(b) => matches!(
            b.operator,
            BinaryOperator::Division
                | BinaryOperator::Multiplication
                | BinaryOperator::Subtraction
                | BinaryOperator::Remainder
        ),
        Expression::UnaryExpression(u) => matches!(
            u.operator,
            UnaryOperator::UnaryNegation | UnaryOperator::UnaryPlus
        ),
        Expression::Identifier(id) => matches!(
            id.name.as_str(),
            "result" | "diff" | "count" | "value" | "val" | "ms" | "offset" | "index" | "idx"
        ),
        _ => false,
    }
}

fn expr_derives_from_full_year(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::CallExpression(call) => {
            matches!(
                call.callee.without_parentheses(),
                Expression::StaticMemberExpression(mem)
                    if matches!(mem.property.name.as_str(), "getFullYear" | "getUTCFullYear")
            )
        }
        Expression::ChainExpression(chain) => match &chain.expression {
            oxc_ast::ast::ChainElement::CallExpression(call) => {
                matches!(
                    call.callee.without_parentheses(),
                    Expression::StaticMemberExpression(mem)
                        if matches!(mem.property.name.as_str(), "getFullYear" | "getUTCFullYear")
                )
            }
            _ => false,
        },
        Expression::BinaryExpression(bin) => {
            !matches!(bin.operator, BinaryOperator::Remainder)
                && (expr_derives_from_full_year(&bin.left)
                    || expr_derives_from_full_year(&bin.right))
        }
        Expression::ConditionalExpression(cond) => {
            expr_derives_from_full_year(&cond.consequent)
                && expr_derives_from_full_year(&cond.alternate)
        }
        _ => false,
    }
}

fn first_arg_can_be_two_digit_year(args: &[Argument<'_>]) -> bool {
    let Some(first) = args.first().and_then(Argument::as_expression) else {
        return false;
    };
    let expr = first.without_parentheses();
    if expr_derives_from_full_year(expr) {
        return false;
    }
    match expr {
        // Explicit 4-digit (or >= 100) numeric literal is safe
        Expression::NumericLiteral(n) => n.value >= 0.0 && n.value < 100.0,
        // Any variable or computed expression can be in 0..99
        _ => true,
    }
}

fn stmts_call_set_full_year(stmts: &[Statement<'_>]) -> bool {
    struct SetYearFinder(bool);
    impl<'a> Visit<'a> for SetYearFinder {
        fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
        fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
        fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
            if let Expression::StaticMemberExpression(mem) = it.callee.without_parentheses()
                && matches!(mem.property.name.as_str(), "setUTCFullYear" | "setFullYear")
            {
                self.0 = true;
                return;
            }
            walk::walk_call_expression(self, it);
        }
    }
    let mut finder = SetYearFinder(false);
    for stmt in stmts {
        finder.visit_statement(stmt);
        if finder.0 {
            return true;
        }
    }
    false
}

fn stmts_guard_finite_or_nan(stmts: &[Statement<'_>]) -> bool {
    struct GuardFinder(bool);
    impl<'a> Visit<'a> for GuardFinder {
        fn visit_function(&mut self, _it: &Function<'a>, _flags: ScopeFlags) {}
        fn visit_arrow_function_expression(&mut self, _it: &ArrowFunctionExpression<'a>) {}
        fn visit_call_expression(&mut self, it: &CallExpression<'a>) {
            match it.callee.without_parentheses() {
                Expression::Identifier(id)
                    if matches!(
                        id.name.as_str(),
                        "isFinite" | "isNaN" | "isInteger" | "asNumber"
                    ) =>
                {
                    self.0 = true;
                    return;
                }
                Expression::StaticMemberExpression(mem)
                    if matches!(
                        mem.property.name.as_str(),
                        "isFinite" | "isNaN" | "isInteger" | "isSafeInteger"
                    ) =>
                {
                    self.0 = true;
                    return;
                }
                _ => {}
            }
            walk::walk_call_expression(self, it);
        }
    }
    let mut finder = GuardFinder(false);
    for stmt in stmts {
        finder.visit_statement(stmt);
        if finder.0 {
            return true;
        }
    }
    false
}

fn is_unrounded_modulo_expr(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::BinaryExpression(bin) if bin.operator == BinaryOperator::Remainder => {
            // If LHS is already rounded/truncated/integer-parsed, it's safe.
            !is_rounded_expr(&bin.left)
        }
        Expression::CallExpression(call) if is_static_member_call(&call.callee, "Math", "abs") => {
            call.arguments
                .first()
                .and_then(Argument::as_expression)
                .is_some_and(is_unrounded_modulo_expr)
        }
        _ => false,
    }
}

fn is_rounded_expr(expr: &Expression<'_>) -> bool {
    match expr.without_parentheses() {
        Expression::CallExpression(call) => match call.callee.without_parentheses() {
            Expression::StaticMemberExpression(mem) => {
                is_ident_expr(&mem.object, "Math")
                    && matches!(
                        mem.property.name.as_str(),
                        "round" | "trunc" | "floor" | "ceil"
                    )
            }
            Expression::Identifier(id) => id.name.as_str() == "parseInt",
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze_jsts_source;

    fn rules_in(path: &str, src: &str) -> Vec<String> {
        analyze_jsts_source(FileId(1), Path::new(path), src)
            .into_iter()
            .map(|d| d.rule_id)
            .collect()
    }

    #[test]
    fn rule_1_typeof_null_positive_and_negative() {
        // Positive: unguarded typeof === "object"
        let bad1 =
            "export function f(c) { const cfg = typeof c === 'object' ? c : {}; return cfg; }\n";
        assert!(rules_in("src/index.js", bad1).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        let bad2 = "export function f(input) { if (typeof input === 'object') { return Object.keys(input); } }\n";
        assert!(rules_in("src/duration.js", bad2).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        // Negative: guarded with &&, !== null, prior else-if null check, optional chaining,
        // pure predicate arrow, or computed-key-only ternary
        let good1 =
            "export function f(x) { if (x && typeof x === 'object') { return Object.keys(x); } }\n";
        assert!(!rules_in("src/index.js", good1).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        let good2 = "export function f(x) { if (x === null) return {}; else if (typeof x === 'object') return x; }\n";
        assert!(!rules_in("src/index.js", good2).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        let good3 = "export const hasTag = (x) => typeof x === 'object' && x?.tag === 1;\n";
        assert!(!rules_in("src/index.js", good3).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        let good4 = "export const isObjectish = (target) => typeof target === 'object';\n";
        assert!(!rules_in("src/common.ts", good4).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        let good5 = "export function toPropertyKey(key) { return typeof key === 'object' || typeof key === 'function' ? Reflect.ownKeys({ [key]: 0 })[0] : key; }\n";
        assert!(!rules_in("src/util.ts", good5).contains(&"JSTS-TYPEOF-NULL-001".to_string()));

        // Test & bench files MUST produce 0 diagnostics
        assert!(rules_in("test/index.test.js", bad1).is_empty());
        assert!(rules_in("packages/bench/benchUtil.ts", bad1).is_empty());
    }

    #[test]
    fn rule_2_static_tzoffset_positive_and_negative() {
        let bad_top = "const localOffset = new Date().getTimezoneOffset();\nexport const f = () => localOffset;\n";
        assert!(rules_in("src/utc.js", bad_top).contains(&"JSTS-STATIC-TZOFFSET-001".to_string()));

        let bad_plugin = "export default (o, c, d) => {\n  const localOffset = (new Date()).getTimezoneOffset();\n  d.utc = () => localOffset;\n};\n";
        assert!(
            rules_in("src/plugin/utc/index.js", bad_plugin)
                .contains(&"JSTS-STATIC-TZOFFSET-001".to_string())
        );

        // Negative: per-timestamp Date(ts).getTimezoneOffset()
        let good = "export function offset(ts) { return -new Date(ts).getTimezoneOffset(); }\n";
        assert!(!rules_in("src/zone.js", good).contains(&"JSTS-STATIC-TZOFFSET-001".to_string()));

        assert!(rules_in("tests/utc.spec.js", bad_top).is_empty());
    }

    #[test]
    fn rule_3_mutate_arg_positive_and_negative() {
        let bad_sort = "export class Interval { static merge(intervals) { return intervals.sort((a, b) => a - b); } }\n";
        assert!(rules_in("src/interval.js", bad_sort).contains(&"JSTS-MUTATE-ARG-001".to_string()));

        let bad_add = "export function monthDiff(a, b) { const x = a.add(1, 'm'); const y = a.add(2, 'm'); return x - y; }\n";
        assert!(rules_in("src/utils.js", bad_add).contains(&"JSTS-MUTATE-ARG-001".to_string()));

        // Negative: cloned before sorting, or intentional accumulator parameter (.push + .reverse)
        let good = "export class Interval { static merge(intervals) { return intervals.slice().sort((a, b) => a - b); } }\n";
        assert!(!rules_in("src/interval.js", good).contains(&"JSTS-MUTATE-ARG-001".to_string()));

        let good_accum = "export function getPath(node, path) { path.push(node.key); path.reverse(); return path; }\n";
        assert!(
            !rules_in("src/patches.ts", good_accum).contains(&"JSTS-MUTATE-ARG-001".to_string())
        );

        assert!(rules_in("test/interval.test.js", bad_sort).is_empty());
    }

    #[test]
    fn rule_4_math_floor_signed_positive_and_negative() {
        let bad = "export function parse($ms) { return Math.floor($ms / MILLISECONDS_A_HOUR); }\n";
        assert!(
            rules_in("src/duration.js", bad).contains(&"JSTS-MATHFLOOR-SIGNED-001".to_string())
        );

        // Negative: Math.abs or Math.trunc or Unix epoch timestamp
        let good1 =
            "export function parse($ms) { return Math.trunc($ms / MILLISECONDS_A_HOUR); }\n";
        assert!(
            !rules_in("src/duration.js", good1).contains(&"JSTS-MATHFLOOR-SIGNED-001".to_string())
        );

        let good2 = "export function unix() { return Math.floor(this.valueOf() / 1000); }\n";
        assert!(
            !rules_in("src/index.js", good2).contains(&"JSTS-MATHFLOOR-SIGNED-001".to_string())
        );

        let good3 =
            "export function pad(neg) { const ms = Math.abs(neg); return Math.floor(ms / 60); }\n";
        assert!(
            !rules_in("src/utils.js", good3).contains(&"JSTS-MATHFLOOR-SIGNED-001".to_string())
        );

        assert!(rules_in("test/duration.test.js", bad).is_empty());
    }

    #[test]
    fn rule_5_falsy_zero_map_positive_and_negative() {
        let bad = "export function diff(unit, result, raw) { return { y: result / 12, m: result }[unit] || raw; }\n";
        assert!(rules_in("src/index.js", bad).contains(&"JSTS-FALSY-ZERO-MAP-001".to_string()));

        let bad_const = "const MONTHS = { jan: 0, feb: 1 };\nexport function getM(k) { return MONTHS[k] || -1; }\n";
        assert!(rules_in("src/cal.js", bad_const).contains(&"JSTS-FALSY-ZERO-MAP-001".to_string()));

        // Negative: fallback is 0, or uses ??
        let good1 = "const MONTHS = { jan: 0, feb: 1 };\nexport function getM(k) { return MONTHS[k] ?? -1; }\n";
        assert!(!rules_in("src/cal.js", good1).contains(&"JSTS-FALSY-ZERO-MAP-001".to_string()));

        let good2 = "const MONTHS = { jan: 0, feb: 1 };\nexport function getM(k) { return MONTHS[k] || 0; }\n";
        assert!(!rules_in("src/cal.js", good2).contains(&"JSTS-FALSY-ZERO-MAP-001".to_string()));

        assert!(rules_in("tests/cal.test.js", bad).is_empty());
    }

    #[test]
    fn rule_6_date_utc_century_positive_and_negative() {
        let bad = "export function dayOfWeek(year, month, day) { return new Date(Date.UTC(year, month - 1, day)).getUTCDay(); }\n";
        assert!(
            rules_in("src/conversions.js", bad)
                .contains(&"JSTS-DATE-UTC-CENTURY-TRAP-001".to_string())
        );

        let bad_two_digit_lit = "export function y99() { return Date.UTC(99, 0, 1); }\n";
        assert!(
            rules_in("src/conversions.js", bad_two_digit_lit)
                .contains(&"JSTS-DATE-UTC-CENTURY-TRAP-001".to_string())
        );

        // Negative: guarded with setUTCFullYear, literal 4-digit year, or derived from getFullYear/getUTCFullYear
        let good1 = "export function objToLocalTS(y, m, d) { let dt = new Date(Date.UTC(y, m - 1, d)); if (y >= 0 && y < 100) dt.setUTCFullYear(y); return +dt; }\n";
        assert!(
            !rules_in("src/util.js", good1).contains(&"JSTS-DATE-UTC-CENTURY-TRAP-001".to_string())
        );

        let good2 = "export function y2k() { return Date.UTC(2000, 0, 1); }\n";
        assert!(
            !rules_in("src/util.js", good2).contains(&"JSTS-DATE-UTC-CENTURY-TRAP-001".to_string())
        );

        let good_full_year_utc = "export function futureUtc(now) { return Date.UTC(now.getUTCFullYear() + 50, 0, 1); }\n";
        assert!(
            !rules_in("src/retry-timing.ts", good_full_year_utc)
                .contains(&"JSTS-DATE-UTC-CENTURY-TRAP-001".to_string())
        );

        let good_full_year_local =
            "export function prevYear(d) { return new Date(d.getFullYear() - 1, 0, 1); }\n";
        assert!(
            !rules_in("src/util.js", good_full_year_local)
                .contains(&"JSTS-DATE-UTC-CENTURY-TRAP-001".to_string())
        );

        assert!(rules_in("test/conversions.test.js", bad).is_empty());
    }

    #[test]
    fn rule_7_mutable_const_array_leak_positive_and_negative() {
        let bad = "export const monthsShort = ['Jan', 'Feb'];\nexport function months() { return monthsShort; }\n";
        assert!(
            rules_in("src/english.js", bad)
                .contains(&"JSTS-MUTABLE-CONST-ARRAY-LEAK-001".to_string())
        );

        // Negative: sliced or frozen
        let good1 = "export const monthsShort = ['Jan', 'Feb'];\nexport function months() { return monthsShort.slice(); }\n";
        assert!(
            !rules_in("src/english.js", good1)
                .contains(&"JSTS-MUTABLE-CONST-ARRAY-LEAK-001".to_string())
        );

        let good2 = "export const monthsShort = Object.freeze(['Jan', 'Feb']);\nexport function months() { return monthsShort; }\n";
        assert!(
            !rules_in("src/english.js", good2)
                .contains(&"JSTS-MUTABLE-CONST-ARRAY-LEAK-001".to_string())
        );

        assert!(rules_in("test/english.test.js", bad).is_empty());
    }

    #[test]
    fn rule_8_domain_ctor_finite_positive_and_negative() {
        let bad = "export class DateTime { static fromSeconds(seconds) { if (typeof seconds !== 'number') throw new Error(); return new DateTime(seconds * 1000); } }\n";
        assert!(
            rules_in("src/datetime.js", bad).contains(&"JSTS-DOMAIN-CTOR-FINITE-001".to_string())
        );

        // Negative: guarded with Number.isFinite
        let good = "export class DateTime { static fromSeconds(seconds) { if (!Number.isFinite(seconds)) throw new Error(); return new DateTime(seconds * 1000); } }\n";
        assert!(
            !rules_in("src/datetime.js", good).contains(&"JSTS-DOMAIN-CTOR-FINITE-001".to_string())
        );

        assert!(rules_in("test/datetime.test.js", bad).is_empty());
    }

    #[test]
    fn rule_9_unrounded_mod_format_positive_and_negative() {
        let bad = "export function formatOffset(offset) { const minutes = Math.abs(offset % 60); return `${padStart(minutes, 2)}`; }\n";
        assert!(
            rules_in("src/util.js", bad).contains(&"JSTS-UNROUNDED-MOD-FORMAT-001".to_string())
        );

        // Negative: rounded before modulo
        let good = "export function formatOffset(offset) { const minutes = Math.abs(Math.trunc(offset) % 60); return `${padStart(minutes, 2)}`; }\n";
        assert!(
            !rules_in("src/util.js", good).contains(&"JSTS-UNROUNDED-MOD-FORMAT-001".to_string())
        );

        assert!(rules_in("test/util.test.js", bad).is_empty());
    }

    #[test]
    fn rule_10_sort_without_compare_positive_and_negative() {
        let bad = "export function splitAt(...dateTimes) { const sorted = dateTimes.map(f).filter(ok).sort(); return sorted; }\n";
        assert!(rules_in("src/interval.js", bad).contains(&"JSTS-SORT-NO-COMPARE-001".to_string()));

        let good_cmp = "export function splitAt(...dateTimes) { return dateTimes.map(f).sort((a, b) => a - b); }\n";
        assert!(
            !rules_in("src/interval.js", good_cmp)
                .contains(&"JSTS-SORT-NO-COMPARE-001".to_string())
        );

        let good_keys = "export function stable(obj) { return JSON.stringify(obj, Object.keys(obj).sort()); }\n";
        assert!(
            !rules_in("src/english.js", good_keys)
                .contains(&"JSTS-SORT-NO-COMPARE-001".to_string())
        );

        assert!(rules_in("test/interval.test.js", bad).is_empty());
    }

    #[test]
    fn rule_11_sec_cfg_guard_dominance_positive_and_negative() {
        let bad = r#"
export async function validatePathWithinRepo(filePath: string, repoRoot: string) {
  const initialPath = resolve(repoRoot, filePath);
  let resolvedPath: string;
  try {
    resolvedPath = await realpath(initialPath);
  } catch {
    return initialPath;
  }
  if (resolvedPath.includes(".git")) {
    throw new Error("forbidden");
  }
  return resolvedPath;
}
"#;
        assert!(
            rules_in("src/mcp/path-validation.ts", bad)
                .contains(&"JSTS-SEC-CFG-GUARD-DOMINANCE-001".to_string())
        );

        let good = r#"
export async function validatePathWithinRepo(filePath: string, repoRoot: string) {
  const initialPath = resolve(repoRoot, filePath);
  let resolvedPath: string;
  try {
    resolvedPath = await realpath(initialPath);
  } catch {
    resolvedPath = initialPath;
  }
  if (resolvedPath.includes(".git")) {
    throw new Error("forbidden");
  }
  return resolvedPath;
}
"#;
        assert!(
            !rules_in("src/mcp/path-validation.ts", good)
                .contains(&"JSTS-SEC-CFG-GUARD-DOMINANCE-001".to_string())
        );
        assert!(rules_in("test/path-validation.test.ts", bad).is_empty());
    }

    #[test]
    fn rule_12_sec_sandbox_secret_file_positive_and_negative() {
        let bad = r#"
function generateEphemeralCA() {
  const keyPath = join(dir, 'ca.key');
  writeFileSync(keyPath, keyPem, { mode: 0o600 });
}
"#;
        assert!(
            rules_in("src/sandbox/mitm-ca.ts", bad)
                .contains(&"JSTS-SEC-SANDBOX-SECRET-FILE-001".to_string())
        );

        // Negative: file explicitly wires credentialDenyOnly / denyRead
        let good = r#"
function generateEphemeralCA(credentialDenyOnly: string[]) {
  const keyPath = join(dir, 'ca.key');
  writeFileSync(keyPath, keyPem, { mode: 0o600 });
  credentialDenyOnly.push(keyPath);
}
"#;
        assert!(
            !rules_in("src/sandbox/mitm-ca.ts", good)
                .contains(&"JSTS-SEC-SANDBOX-SECRET-FILE-001".to_string())
        );
        assert!(rules_in("test/mitm-ca.test.ts", bad).is_empty());
    }

    #[test]
    fn rule_13_sec_spawn_env_scrub_positive_and_negative() {
        let bad = r#"
async function executeClaudeCommand(cli: string, args: string[]) {
  const child = spawn(cli, args, { stdio: "inherit" });
  return child;
}
"#;
        assert!(
            rules_in("src/install-plugins.ts", bad)
                .contains(&"JSTS-SEC-SPAWN-ENV-SCRUB-001".to_string())
        );

        // Negative: explicit scrubbed env passed
        let good = r#"
async function executeClaudeCommand(cli: string, args: string[]) {
  const child = spawn(cli, args, { stdio: "inherit", env: buildScrubbedEnv() });
  return child;
}
"#;
        assert!(
            !rules_in("src/install-plugins.ts", good)
                .contains(&"JSTS-SEC-SPAWN-ENV-SCRUB-001".to_string())
        );
        assert!(rules_in("test/install-plugins.test.ts", bad).is_empty());
    }

    #[test]
    fn catalog_contains_all_bug_hunt_rules_and_suppression_works() {
        let ids: HashSet<&str> = crate::jsts_fast_rule_catalog()
            .iter()
            .map(|doc| doc.id)
            .collect();
        for expected in [
            "JSTS-TYPEOF-NULL-001",
            "JSTS-STATIC-TZOFFSET-001",
            "JSTS-MUTATE-ARG-001",
            "JSTS-MATHFLOOR-SIGNED-001",
            "JSTS-FALSY-ZERO-MAP-001",
            "JSTS-DATE-UTC-CENTURY-TRAP-001",
            "JSTS-MUTABLE-CONST-ARRAY-LEAK-001",
            "JSTS-DOMAIN-CTOR-FINITE-001",
            "JSTS-UNROUNDED-MOD-FORMAT-001",
            "JSTS-SORT-NO-COMPARE-001",
            "JSTS-SEC-CFG-GUARD-DOMINANCE-001",
            "JSTS-SEC-SANDBOX-SECRET-FILE-001",
            "JSTS-SEC-SPAWN-ENV-SCRUB-001",
        ] {
            assert!(ids.contains(expected), "missing {expected} in catalog");
        }

        let suppressed = "export function dayOfWeek(y, m, d) {\n  // riffty: ignore[JSTS-DATE-UTC-CENTURY-TRAP-001] -- intentional\n  return new Date(Date.UTC(y, m - 1, d)).getUTCDay();\n}\n";
        assert!(rules_in("src/conversions.js", suppressed).is_empty());
    }
}
