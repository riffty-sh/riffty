use std::collections::HashSet;

use ast_grep_language::{Go, LanguageExt};
use riffty_adapter_refaster::{RefasterYamlRule, evaluate_go_refaster_rules};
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

/// Documentation metadata for all built-in Tier 1 Go rules (used by `riffty explain` and SARIF).
pub fn go_fast_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "GO-001",
            name: "go-sec-tls-insecure-skip-verify",
            language: Language::Go,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Never set `InsecureSkipVerify: true` in TLS configuration (CWE-295).",
            rationale: "Disabling TLS certificate validation exposes HTTPS/gRPC connections to trivial Man-in-the-Middle attacks.",
            bad_example: "cfg := &tls.Config{InsecureSkipVerify: true}",
            good_example: "cfg := &tls.Config{InsecureSkipVerify: false}",
            reference_url: Some("https://cwe.mitre.org/data/definitions/295.html"),
        },
        RuleDoc {
            id: "GO-002",
            name: "go-sec-shell-command-injection",
            language: Language::Go,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid passing non-literal arguments to `exec.Command(\"sh\"|\"bash\"|\"cmd\", \"-c\", ...)` (CWE-78).",
            rationale: "Invoking a shell with interpolated or variable arguments enables OS command injection. Pass the executable and discrete arguments directly to `exec.Command(prog, arg1, arg2)`.",
            bad_example: "exec.Command(\"sh\", \"-c\", \"rm -rf \"+dir)",
            good_example: "os.RemoveAll(dir)",
            reference_url: Some("https://cwe.mitre.org/data/definitions/78.html"),
        },
        RuleDoc {
            id: "GO-003",
            name: "go-sec-weak-hash-md5-sha1",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid weak cryptographic hash packages `crypto/md5` and `crypto/sha1` (CWE-327).",
            rationale: "MD5 and SHA-1 are cryptographically broken and vulnerable to practical collision attacks. Prefer `crypto/sha256` or `crypto/sha512`.",
            bad_example: "import \"crypto/md5\"\nsum := md5.Sum(data)",
            good_example: "import \"crypto/sha256\"\nsum := sha256.Sum256(data)",
            reference_url: Some("https://cwe.mitre.org/data/definitions/327.html"),
        },
        RuleDoc {
            id: "GO-004",
            name: "go-sec-math-rand-for-secrets",
            language: Language::Go,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Do not use `math/rand` for generating secrets, tokens, keys, or nonces (CWE-338).",
            rationale: "`math/rand` is a deterministic PRNG whose outputs can be predicted. Use `crypto/rand` for all security-sensitive randomness.",
            bad_example: "token := fmt.Sprintf(\"%x\", rand.Int63())",
            good_example: "var buf [32]byte\n_, err := cryptoRand.Read(buf[:])",
            reference_url: Some("https://cwe.mitre.org/data/definitions/338.html"),
        },
        RuleDoc {
            id: "GO-005",
            name: "go-sec-sql-injection",
            language: Language::Go,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid SQL string concatenation or `fmt.Sprintf` in `.Query`/`.Exec` calls (CWE-89).",
            rationale: "Concatenating or formatting untrusted values into SQL queries enables SQL injection. Use parameterized placeholders (`$1`, `?`).",
            bad_example: "db.Query(\"SELECT * FROM users WHERE id = \" + id)",
            good_example: "db.Query(\"SELECT * FROM users WHERE id = $1\", id)",
            reference_url: Some("https://cwe.mitre.org/data/definitions/89.html"),
        },
        RuleDoc {
            id: "GO-006",
            name: "go-sec-http-listen-and-serve-no-timeout",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `http.ListenAndServe` without explicit server timeouts (CWE-400).",
            rationale: "`http.ListenAndServe` uses an `http.Server` with zero timeouts, exposing services to Slowloris / resource-exhaustion attacks. Configure `&http.Server{ReadHeaderTimeout: ...}`.",
            bad_example: "http.ListenAndServe(\":8080\", mux)",
            good_example: "srv := &http.Server{Addr: \":8080\", Handler: mux, ReadHeaderTimeout: 5 * time.Second}\nsrv.ListenAndServe()",
            reference_url: Some("https://cwe.mitre.org/data/definitions/400.html"),
        },
        RuleDoc {
            id: "GO-007",
            name: "go-bug-defer-in-loop",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `defer` directly inside a `for` loop; deferred calls run only when the enclosing function returns.",
            rationale: "Deferring resource cleanup inside a loop accumulates open file descriptors or locks until function exit. Extract the iteration body into a helper function or close explicitly.",
            bad_example: "for _, p := range paths {\n    f, _ := os.Open(p)\n    defer f.Close()\n}",
            good_example: "for _, p := range paths {\n    if err := processFile(p); err != nil { return err }\n}",
            reference_url: Some("https://go.dev/doc/effective_go#defer"),
        },
        RuleDoc {
            id: "GO-008",
            name: "go-bug-discarded-close-write-error",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Do not explicitly discard errors returned by `Close()` or `Write()` (`_ = x.Close()`).",
            rationale: "Buffered writers and network/file handles flush pending data during `Write` and `Close`; discarding these errors silently drops write failures and data corruption.",
            bad_example: "_ = f.Close()",
            good_example: "if err := f.Close(); err != nil {\n    return err\n}",
            reference_url: Some("https://go.dev/doc/effective_go#errors"),
        },
        RuleDoc {
            id: "GO-009",
            name: "go-perf-quadratic-string-concat-loop",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid quadratic string concatenation (`s += ...` or `s = s + ...`) inside a `for` loop.",
            rationale: "Go strings are immutable; concatenating in a loop allocates and copies the accumulated prefix in O(n^2) time. Use `strings.Builder` instead.",
            bad_example: "var out string\nfor _, item := range items {\n    out += item\n}",
            good_example: "var b strings.Builder\nfor _, item := range items {\n    b.WriteString(item)\n}",
            reference_url: Some("https://pkg.go.dev/strings#Builder"),
        },
        RuleDoc {
            id: "GO-010",
            name: "go-rel-time-after-in-for-select",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `time.After(...)` inside a `for` + `select` loop (timer memory leak).",
            rationale: "Each iteration allocates a new `time.Timer` that cannot be garbage-collected until it fires. Reuse a `time.NewTimer` and call `Stop()`/`Reset()`.",
            bad_example: "for {\n    select {\n    case <-ch:\n    case <-time.After(time.Minute):\n    }\n}",
            good_example: "t := time.NewTimer(time.Minute)\ndefer t.Stop()\nfor {\n    select {\n    case <-ch:\n        if !t.Stop() { <-t.C }\n        t.Reset(time.Minute)\n    case <-t.C:\n    }\n}",
            reference_url: Some("https://pkg.go.dev/time#After"),
        },
        RuleDoc {
            id: "GO-011",
            name: "go-sec-predictable-temp-path",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid predictable paths under `/tmp` via `filepath.Join(\"/tmp\", ...)` (CWE-377).",
            rationale: "Predictable filenames in shared temporary directories enable symlink and TOCTOU race attacks. Use `os.CreateTemp(\"\", \"prefix-*\")` or `os.MkdirTemp(\"\", \"prefix-*\")`.",
            bad_example: "p := filepath.Join(\"/tmp\", \"app.lock\")",
            good_example: "f, err := os.CreateTemp(\"\", \"app-*.lock\")",
            reference_url: Some("https://cwe.mitre.org/data/definitions/377.html"),
        },
        RuleDoc {
            id: "GO-012",
            name: "go-rel-empty-err-check",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid empty `if err != nil {}` blocks that silently swallow errors.",
            rationale: "An empty error-handling branch hides failures and makes production incidents impossible to diagnose. Return, wrap, or explicitly log the error.",
            bad_example: "if err != nil {\n}",
            good_example: "if err != nil {\n    return fmt.Errorf(\"operation failed: %w\", err)\n}",
            reference_url: Some("https://go.dev/doc/effective_go#errors"),
        },
    ]
}

#[derive(Default)]
pub struct GoFastAnalyzer {
    pub refaster_rules: Vec<RefasterYamlRule>,
}

impl GoFastAnalyzer {
    pub fn with_refaster_rules(refaster_rules: Vec<RefasterYamlRule>) -> Self {
        Self { refaster_rules }
    }
}

impl LanguageAnalyzerPort for GoFastAnalyzer {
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

            let mut file_diags = Vec::new();
            if !is_go_test_path(&wf.relative_path) {
                file_diags.extend(analyze_go_builtin(wf.file_id, &wf.source));
            }
            if !self.refaster_rules.is_empty() {
                file_diags.extend(evaluate_go_refaster_rules(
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
                language: Language::Go,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-go (in-process, 12 built-in rules + {} custom YAML rule(s))",
                    self.refaster_rules.len()
                )),
                degraded_reason: None,
                remediation_hint: Some(
                    "Go currently runs at Tier 1 (tree-sitter-go); Tier 2 semantic analysis (riffty-go-runner via go/types) is available when configured."
                        .to_string(),
                ),
            },
        })
    }
}

pub fn is_go_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm.ends_with("_test.go")
        || norm.contains("/testdata/")
        || norm.starts_with("testdata/")
        || norm.contains("/vendor/")
        || norm.starts_with("vendor/")
        || norm.ends_with(".pb.go")
        || norm.ends_with("_gen.go")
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

fn unquote_go_string(s: &str) -> Option<&str> {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Some(&s[1..s.len() - 1])
    } else if s.len() >= 2 && s.starts_with('`') && s.ends_with('`') {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn is_string_literal_kind(kind: &str) -> bool {
    matches!(kind, "interpreted_string_literal" | "raw_string_literal")
}

fn is_numeric_literal_kind(kind: &str) -> bool {
    matches!(
        kind,
        "int_literal" | "float_literal" | "imaginary_literal" | "rune_literal"
    )
}

fn has_secret_keyword(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret", "token", "key", "nonce", "salt", "password", "passwd", "csrf", "session", "otp",
        "apikey", "api_key", "auth",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn has_string_var_hint(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "s" | "str"
            | "out"
            | "output"
            | "res"
            | "result"
            | "buf"
            | "body"
            | "sql"
            | "query"
            | "line"
            | "lines"
            | "html"
            | "msg"
            | "message"
            | "text"
            | "csv"
            | "path"
            | "url"
            | "acc"
    ) || lower.contains("str")
        || lower.contains("sql")
        || lower.contains("html")
        || lower.contains("text")
        || lower.contains("msg")
}

fn collect_call_args<'a, D: ast_grep_core::Doc>(
    call: &ast_grep_core::Node<'a, D>,
) -> Vec<ast_grep_core::Node<'a, D>> {
    let Some(args) = call.field("arguments") else {
        return Vec::new();
    };
    args.children().filter(|c| c.is_named()).collect()
}

fn split_selector<D: ast_grep_core::Doc>(
    node: &ast_grep_core::Node<'_, D>,
) -> Option<(String, String)> {
    if node.kind() != "selector_expression" {
        return None;
    }
    let operand = node.field("operand")?.text().to_string();
    let field = node.field("field")?.text().to_string();
    Some((operand, field))
}

fn is_in_for_loop<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    for anc in node.ancestors() {
        let k = anc.kind();
        if k == "for_statement" {
            return true;
        }
        if matches!(
            k.as_ref(),
            "func_literal" | "function_declaration" | "method_declaration"
        ) {
            return false;
        }
    }
    false
}

fn is_in_for_select_loop<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    let mut saw_select = false;
    for anc in node.ancestors() {
        let k = anc.kind();
        if k == "select_statement" {
            saw_select = true;
        } else if k == "for_statement" {
            if saw_select {
                return true;
            }
        } else if matches!(
            k.as_ref(),
            "func_literal" | "function_declaration" | "method_declaration"
        ) {
            return false;
        }
    }
    false
}

fn enclosing_func_name<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> Option<String> {
    for anc in node.ancestors() {
        let k = anc.kind();
        if (k == "function_declaration" || k == "method_declaration")
            && let Some(name) = anc.field("name")
        {
            return Some(name.text().to_string());
        }
    }
    None
}

fn collect_string_vars_in_enclosing_func<D: ast_grep_core::Doc>(
    node: &ast_grep_core::Node<'_, D>,
) -> HashSet<String> {
    let mut vars = HashSet::new();
    let Some(func) = node.ancestors().find(|a| {
        matches!(
            a.kind().as_ref(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    }) else {
        return vars;
    };

    for n in func.dfs() {
        let k = n.kind();
        if k == "var_spec" {
            if let Some(ty) = n.field("type")
                && ty.text() == "string"
                && let Some(name) = n.field("name")
            {
                vars.insert(name.text().to_string());
            } else if let Some(val) = n.field("value")
                && val.dfs().any(|c| is_string_literal_kind(&c.kind()))
                && let Some(name) = n.field("name")
            {
                vars.insert(name.text().to_string());
            }
        } else if k == "short_var_declaration"
            && let Some(lhs) = n.field("left")
            && let Some(rhs) = n.field("right")
        {
            let rhs_has_str = rhs.dfs().any(|c| is_string_literal_kind(&c.kind()));
            if rhs_has_str {
                for id in lhs.children().filter(|c| c.kind() == "identifier") {
                    vars.insert(id.text().to_string());
                }
            }
        }
    }
    vars
}

fn collect_dynamic_sql_vars<D: ast_grep_core::Doc>(
    node: &ast_grep_core::Node<'_, D>,
) -> HashSet<String> {
    let mut vars = HashSet::new();
    let Some(func) = node.ancestors().find(|a| {
        matches!(
            a.kind().as_ref(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    }) else {
        return vars;
    };

    for n in func.dfs() {
        let k = n.kind();
        if (k == "short_var_declaration" || k == "assignment_statement")
            && let Some(lhs) = n.field("left")
            && let Some(rhs) = n.field("right")
        {
            let rhs_text = rhs.text();
            let upper = rhs_text.to_ascii_uppercase();
            let looks_sql = upper.contains("SELECT ")
                || upper.contains("INSERT ")
                || upper.contains("UPDATE ")
                || upper.contains("DELETE ");
            let is_dynamic = rhs_text.contains("fmt.Sprintf")
                || rhs
                    .dfs()
                    .any(|c| c.kind() == "binary_expression" && c.text().contains('+'));
            if looks_sql && is_dynamic {
                for id in lhs.children().filter(|c| c.kind() == "identifier") {
                    vars.insert(id.text().to_string());
                }
            }
        }
    }
    vars
}

fn expr_is_dynamic_sql<D: ast_grep_core::Doc>(
    expr: &ast_grep_core::Node<'_, D>,
    dynamic_sql_vars: &HashSet<String>,
) -> bool {
    let k = expr.kind();
    if k == "binary_expression" {
        if let Some(op) = expr.field("operator")
            && op.text() == "+"
        {
            return true;
        }
    }
    if k == "call_expression"
        && let Some(func) = expr.field("function")
        && let Some((recv, method)) = split_selector(&func)
        && recv == "fmt"
        && method == "Sprintf"
    {
        return true;
    }
    if k == "identifier" && dynamic_sql_vars.contains(expr.text().as_ref()) {
        return true;
    }
    false
}

fn is_predictable_tmp_call<D: ast_grep_core::Doc>(call: &ast_grep_core::Node<'_, D>) -> bool {
    let Some(func) = call.field("function") else {
        return false;
    };
    let Some((recv, method)) = split_selector(&func) else {
        return false;
    };
    let args = collect_call_args(call);
    if args.is_empty() {
        return false;
    }

    if (recv == "filepath" || recv == "path") && method == "Join" {
        let first = &args[0];
        let first_text = first.text();
        if let Some(unq) = unquote_go_string(&first_text) {
            if unq == "/tmp" || unq.starts_with("/tmp/") {
                return true;
            }
        }
        if first_text.trim() == "os.TempDir()" && args.len() >= 2 {
            return true;
        }
    }

    if recv == "os" && matches!(method.as_str(), "Create" | "WriteFile" | "OpenFile") {
        let first_text = args[0].text();
        if let Some(unq) = unquote_go_string(&first_text)
            && unq.starts_with("/tmp/")
        {
            return true;
        }
    }

    false
}

/// Core deterministic Tier 1 Go analyzer implementing rules `GO-001` through `GO-012`.
pub fn analyze_go_builtin(file_id: FileId, source: &str) -> Vec<Diagnostic> {
    let grep = Go.ast_grep(source);
    let root = grep.root();
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();

    // Pre-scan imports for GO-003 (crypto/md5, crypto/sha1) and GO-004 (math/rand).
    let mut has_weak_hash_import = false;
    let mut math_rand_alias: Option<String> = None;

    for node in root.dfs() {
        if node.kind() == "import_spec"
            && let Some(path_node) = node.field("path")
            && let Some(pkg) = unquote_go_string(&path_node.text())
        {
            if pkg == "crypto/md5" || pkg == "crypto/sha1" {
                has_weak_hash_import = true;
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "GO-003") {
                    out.push(Diagnostic {
                        rule_id: "GO-003".to_string(),
                        rule_name: "go-sec-weak-hash-md5-sha1".to_string(),
                        severity: Severity::Warning,
                        file_id,
                        range,
                        message: format!(
                            "Weak cryptographic hash package `{pkg}` is broken (CWE-327); prefer `crypto/sha256` or `crypto/sha512`."
                        ),
                        type_proof: None,
                        fix: None,
                    });
                }
            } else if pkg == "math/rand" || pkg == "math/rand/v2" {
                let alias = node
                    .field("name")
                    .map(|n| n.text().to_string())
                    .unwrap_or_else(|| "rand".to_string());
                if alias != "_" && alias != "." {
                    math_rand_alias = Some(alias);
                }
            }
        }
    }

    for node in root.dfs() {
        let kind = node.kind();

        // GO-001: InsecureSkipVerify: true (struct keyed_element) -> Safe autofix to false
        if kind == "keyed_element" {
            let children: Vec<_> = node.children().filter(|c| c.is_named()).collect();
            if children.len() == 2 {
                let key_text = children[0].text();
                let val_node = &children[1];
                let val_text = val_node.text();
                if key_text.trim() == "InsecureSkipVerify" && val_text.trim() == "true" {
                    let r = node.range();
                    let range = TextRange::new(r.start as u32, r.end as u32);
                    if !is_suppressed(&line_index, source, range.start, "GO-001") {
                        let vr = val_node.range();
                        let edit_range = TextRange::new(vr.start as u32, vr.end as u32);
                        out.push(Diagnostic {
                            rule_id: "GO-001".to_string(),
                            rule_name: "go-sec-tls-insecure-skip-verify".to_string(),
                            severity: Severity::Error,
                            file_id,
                            range,
                            message: "TLS certificate verification is disabled (`InsecureSkipVerify: true`, CWE-295). Set `InsecureSkipVerify: false`.".to_string(),
                            type_proof: None,
                            fix: Some(Fix {
                                title: "Set InsecureSkipVerify to false".to_string(),
                                applicability: Applicability::Safe,
                                edits: vec![Edit {
                                    range: edit_range,
                                    replacement: "false".to_string(),
                                }],
                                required_imports: Vec::new(),
                            }),
                        });
                    }
                }
            }
        }

        // GO-001 (assignment form): cfg.InsecureSkipVerify = true -> Safe autofix
        // GO-008: _ = x.Close() / _, _ = x.Write(...)
        // GO-009: quadratic string concat inside for loop (s += ... / s = s + ...)
        if kind == "assignment_statement" {
            let lhs = node.field("left");
            let rhs = node.field("right");
            let op = node.field("operator").map(|o| o.text().to_string());

            if let (Some(lhs_n), Some(rhs_n)) = (lhs, rhs) {
                let lhs_text = lhs_n.text();
                let rhs_text = rhs_n.text();

                // GO-001 assignment form
                if op.as_deref() == Some("=")
                    && lhs_text.trim().ends_with(".InsecureSkipVerify")
                    && rhs_text.trim() == "true"
                {
                    let r = node.range();
                    let range = TextRange::new(r.start as u32, r.end as u32);
                    if !is_suppressed(&line_index, source, range.start, "GO-001") {
                        let vr = rhs_n.range();
                        let edit_range = TextRange::new(vr.start as u32, vr.end as u32);
                        out.push(Diagnostic {
                            rule_id: "GO-001".to_string(),
                            rule_name: "go-sec-tls-insecure-skip-verify".to_string(),
                            severity: Severity::Error,
                            file_id,
                            range,
                            message: "TLS certificate verification is disabled (`InsecureSkipVerify = true`, CWE-295). Set to `false`.".to_string(),
                            type_proof: None,
                            fix: Some(Fix {
                                title: "Set InsecureSkipVerify to false".to_string(),
                                applicability: Applicability::Safe,
                                edits: vec![Edit {
                                    range: edit_range,
                                    replacement: "false".to_string(),
                                }],
                                required_imports: Vec::new(),
                            }),
                        });
                    }
                }

                // GO-008: explicitly discarded error on Close()/Write()/WriteString()/Flush()
                if op.as_deref() == Some("=") {
                    let lhs_items: Vec<_> = lhs_n.children().filter(|c| c.is_named()).collect();
                    let last_is_blank = lhs_items
                        .last()
                        .is_some_and(|item| item.text().trim() == "_");
                    if last_is_blank {
                        let rhs_items: Vec<_> = rhs_n.children().filter(|c| c.is_named()).collect();
                        if let Some(call) = rhs_items.first()
                            && call.kind() == "call_expression"
                            && let Some(func) = call.field("function")
                            && let Some((_, method)) = split_selector(&func)
                            && matches!(method.as_str(), "Close" | "Write" | "WriteString" | "Flush")
                        {
                            let r = node.range();
                            let range = TextRange::new(r.start as u32, r.end as u32);
                            if !is_suppressed(&line_index, source, range.start, "GO-008") {
                                out.push(Diagnostic {
                                    rule_id: "GO-008".to_string(),
                                    rule_name: "go-bug-discarded-close-write-error".to_string(),
                                    severity: Severity::Warning,
                                    file_id,
                                    range,
                                    message: format!(
                                        "Error returned by `{method}()` is explicitly discarded with `_`; handle or propagate the error."
                                    ),
                                    type_proof: None,
                                    fix: None,
                                });
                            }
                        }
                    }
                }

                // GO-009: quadratic string concatenation inside a for loop
                if is_in_for_loop(&node) {
                    let lhs_ident = lhs_text.trim();
                    let is_simple_ident = !lhs_ident.is_empty()
                        && lhs_ident
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || c == '_');

                    if is_simple_ident {
                        let rhs_first = rhs_n.children().find(|c| c.is_named());
                        let is_plus_eq = op.as_deref() == Some("+=");
                        let is_self_add = op.as_deref() == Some("=")
                            && rhs_first.as_ref().is_some_and(|e| {
                                e.kind() == "binary_expression"
                                    && e.field("operator").is_some_and(|o| o.text() == "+")
                                    && e.field("left").is_some_and(|l| l.text().trim() == lhs_ident)
                            });

                        if is_plus_eq || is_self_add {
                            let rhs_is_numeric = rhs_first
                                .as_ref()
                                .is_some_and(|e| is_numeric_literal_kind(&e.kind()));
                            if !rhs_is_numeric {
                                let rhs_has_string_evidence = rhs_n.dfs().any(|c| {
                                    is_string_literal_kind(&c.kind())
                                        || c.text() == "fmt.Sprintf"
                                        || c.text().starts_with("string(")
                                });
                                let str_vars = collect_string_vars_in_enclosing_func(&node);
                                if rhs_has_string_evidence
                                    || str_vars.contains(lhs_ident)
                                    || has_string_var_hint(lhs_ident)
                                {
                                    let r = node.range();
                                    let range = TextRange::new(r.start as u32, r.end as u32);
                                    if !is_suppressed(&line_index, source, range.start, "GO-009") {
                                        out.push(Diagnostic {
                                            rule_id: "GO-009".to_string(),
                                            rule_name: "go-perf-quadratic-string-concat-loop".to_string(),
                                            severity: Severity::Warning,
                                            file_id,
                                            range,
                                            message: format!(
                                                "Quadratic string concatenation on `{lhs_ident}` inside a `for` loop; use `strings.Builder` instead."
                                            ),
                                            type_proof: None,
                                            fix: None,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // GO-007: defer inside a for loop
        if kind == "defer_statement" && is_in_for_loop(&node) {
            let r = node.range();
            let range = TextRange::new(r.start as u32, r.end as u32);
            if !is_suppressed(&line_index, source, range.start, "GO-007") {
                out.push(Diagnostic {
                    rule_id: "GO-007".to_string(),
                    rule_name: "go-bug-defer-in-loop".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: "`defer` inside a `for` loop defers execution until function exit, leaking resources across iterations.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }
        }

        // GO-012: empty `if err != nil {}`
        if kind == "if_statement"
            && let Some(cond) = node.field("condition")
            && let Some(cons) = node.field("consequence")
        {
            if cond.kind() == "binary_expression"
                && cond.field("operator").is_some_and(|o| o.text() == "!=")
                && let Some(left) = cond.field("left")
                && let Some(right) = cond.field("right")
            {
                let ltxt = left.text();
                let rtxt = right.text();
                let is_err_check = (ltxt.trim() == "err" || ltxt.trim().ends_with("Err"))
                    && rtxt.trim() == "nil";
                let has_statements = cons
                    .children()
                    .any(|c| c.is_named() && c.kind() != "comment");
                if is_err_check && !has_statements {
                    let r = node.range();
                    let range = TextRange::new(r.start as u32, r.end as u32);
                    if !is_suppressed(&line_index, source, range.start, "GO-012") {
                        out.push(Diagnostic {
                            rule_id: "GO-012".to_string(),
                            rule_name: "go-rel-empty-err-check".to_string(),
                            severity: Severity::Warning,
                            file_id,
                            range,
                            message: "Empty `if err != nil {}` block silently swallows errors; return, wrap, or log the error.".to_string(),
                            type_proof: None,
                            fix: None,
                        });
                    }
                }
            }
        }

        // Call-based rules: GO-002, GO-003 (fallback), GO-004, GO-005, GO-006, GO-010, GO-011
        if kind == "call_expression"
            && let Some(func) = node.field("function")
            && let Some((recv, method)) = split_selector(&func)
        {
            let r = node.range();
            let range = TextRange::new(r.start as u32, r.end as u32);

            // GO-002: exec.Command("sh"|"bash"|"cmd", "-c", non_literal)
            if recv == "exec" && (method == "Command" || method == "CommandContext") {
                let args = collect_call_args(&node);
                let offset = if method == "CommandContext" { 1 } else { 0 };
                if args.len() > offset + 2 {
                    let shell_txt = args[offset].text();
                    let flag_txt = args[offset + 1].text();
                    let shell_arg = unquote_go_string(&shell_txt).unwrap_or("");
                    let flag_arg = unquote_go_string(&flag_txt).unwrap_or("");
                    let cmd_arg = &args[offset + 2];
                    let is_shell = matches!(
                        shell_arg,
                        "sh" | "bash" | "/bin/sh" | "/bin/bash" | "cmd" | "cmd.exe"
                    );
                    let is_exec_flag = matches!(flag_arg, "-c" | "/c" | "/C");
                    if is_shell
                        && is_exec_flag
                        && !is_string_literal_kind(&cmd_arg.kind())
                        && !is_suppressed(&line_index, source, range.start, "GO-002")
                    {
                        out.push(Diagnostic {
                            rule_id: "GO-002".to_string(),
                            rule_name: "go-sec-shell-command-injection".to_string(),
                            severity: Severity::Error,
                            file_id,
                            range,
                            message: format!(
                                "Shell command injection risk in `exec.{method}(\"{shell_arg}\", \"{flag_arg}\", ...)` with non-literal argument (CWE-78)."
                            ),
                            type_proof: None,
                            fix: None,
                        });
                    }
                }
            }

            // GO-003 fallback when snippet uses md5.New/md5.Sum/sha1.New/sha1.Sum without import
            if !has_weak_hash_import
                && (recv == "md5" || recv == "sha1")
                && (method == "New" || method == "Sum")
                && !is_suppressed(&line_index, source, range.start, "GO-003")
            {
                out.push(Diagnostic {
                    rule_id: "GO-003".to_string(),
                    rule_name: "go-sec-weak-hash-md5-sha1".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: format!(
                        "Weak cryptographic hash `{recv}.{method}` is broken (CWE-327); prefer `crypto/sha256` or `crypto/sha512`."
                    ),
                    type_proof: None,
                    fix: None,
                });
            }

            // GO-004: math/rand used for secret/token/key generation
            if let Some(ref alias) = math_rand_alias
                && recv == *alias
                && (method.starts_with("Int")
                    || method.starts_with("Uint")
                    || method.starts_with("Float")
                    || method == "Read"
                    || method == "Perm"
                    || method == "New")
            {
                let in_secret_fn = enclosing_func_name(&node)
                    .is_some_and(|fn_name| has_secret_keyword(&fn_name));
                let in_secret_assign = node.ancestors().any(|anc| {
                    let ak = anc.kind();
                    if ak == "short_var_declaration" || ak == "assignment_statement" {
                        anc.field("left")
                            .is_some_and(|l| has_secret_keyword(&l.text()))
                    } else if ak == "var_spec" {
                        anc.field("name")
                            .is_some_and(|n| has_secret_keyword(&n.text()))
                    } else {
                        false
                    }
                });
                if (in_secret_fn || in_secret_assign)
                    && !is_suppressed(&line_index, source, range.start, "GO-004")
                {
                    out.push(Diagnostic {
                        rule_id: "GO-004".to_string(),
                        rule_name: "go-sec-math-rand-for-secrets".to_string(),
                        severity: Severity::Error,
                        file_id,
                        range,
                        message: format!(
                            "Non-cryptographic `math/rand` (`{recv}.{method}`) used in security-sensitive context (CWE-338); use `crypto/rand`."
                        ),
                        type_proof: None,
                        fix: None,
                    });
                }
            }

            // GO-005: SQL string concatenation / fmt.Sprintf in .Query/.Exec
            if matches!(
                method.as_str(),
                "Query"
                    | "Exec"
                    | "QueryRow"
                    | "QueryContext"
                    | "ExecContext"
                    | "QueryRowContext"
                    | "Prepare"
                    | "PrepareContext"
            ) {
                let args = collect_call_args(&node);
                let query_idx = if method.ends_with("Context") { 1 } else { 0 };
                if let Some(q_arg) = args.get(query_idx) {
                    let dyn_vars = collect_dynamic_sql_vars(&node);
                    if expr_is_dynamic_sql(q_arg, &dyn_vars)
                        && !is_suppressed(&line_index, source, range.start, "GO-005")
                    {
                        out.push(Diagnostic {
                            rule_id: "GO-005".to_string(),
                            rule_name: "go-sec-sql-injection".to_string(),
                            severity: Severity::Error,
                            file_id,
                            range,
                            message: format!(
                                "Dynamic SQL string passed to `.{method}(...)` is vulnerable to SQL injection (CWE-89); use parameterized placeholders."
                            ),
                            type_proof: None,
                            fix: None,
                        });
                    }
                }
            }

            // GO-006: http.ListenAndServe(...) without server timeouts
            if recv == "http"
                && (method == "ListenAndServe" || method == "ListenAndServeTLS")
                && !is_suppressed(&line_index, source, range.start, "GO-006")
            {
                out.push(Diagnostic {
                    rule_id: "GO-006".to_string(),
                    rule_name: "go-sec-http-listen-and-serve-no-timeout".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: format!(
                        "`http.{method}` has no Read/Write/Idle timeouts (CWE-400); construct an explicit `&http.Server{{ReadHeaderTimeout: ...}}`."
                    ),
                    type_proof: None,
                    fix: None,
                });
            }

            // GO-010: time.After(...) inside a for + select loop
            if recv == "time"
                && method == "After"
                && is_in_for_select_loop(&node)
                && !is_suppressed(&line_index, source, range.start, "GO-010")
            {
                out.push(Diagnostic {
                    rule_id: "GO-010".to_string(),
                    rule_name: "go-rel-time-after-in-for-select".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: "`time.After(...)` inside a `for` + `select` loop leaks a `time.Timer` on every iteration; reuse `time.NewTimer`.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }

            // GO-011: predictable /tmp path
            if is_predictable_tmp_call(&node)
                && !is_suppressed(&line_index, source, range.start, "GO-011")
            {
                out.push(Diagnostic {
                    rule_id: "GO-011".to_string(),
                    rule_name: "go-sec-predictable-temp-path".to_string(),
                    severity: Severity::Warning,
                    file_id,
                    range,
                    message: "Predictable temporary path under `/tmp` is vulnerable to symlink/TOCTOU attacks (CWE-377); use `os.CreateTemp` or `os.MkdirTemp`.".to_string(),
                    type_proof: None,
                    fix: None,
                });
            }
        }
    }

    out.sort_by(|a, b| {
        a.range
            .start
            .cmp(&b.range.start)
            .then(a.range.end.cmp(&b.range.end))
            .then(a.rule_id.cmp(&b.rule_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use riffty_core::{
        AnalyzePassRequest, Applicability, FileId, Language, LanguageAnalyzerPort, WorkspaceFile,
    };

    use super::{GoFastAnalyzer, analyze_go_builtin, go_fast_rule_catalog};

    fn run_go(source: &str) -> Vec<riffty_core::Diagnostic> {
        analyze_go_builtin(FileId(1), source)
    }

    fn apply_first_fix(source: &str, diag: &riffty_core::Diagnostic) -> String {
        let fix = diag.fix.as_ref().expect("expected fix");
        assert_eq!(fix.applicability, Applicability::Safe);
        let edit = &fix.edits[0];
        let mut out = String::new();
        out.push_str(&source[..edit.range.start.0 as usize]);
        out.push_str(&edit.replacement);
        out.push_str(&source[edit.range.end.0 as usize..]);
        out
    }

    #[test]
    fn catalog_has_all_12_rules() {
        let cat = go_fast_rule_catalog();
        assert_eq!(cat.len(), 12);
        for (i, doc) in cat.iter().enumerate() {
            assert_eq!(doc.id, format!("GO-{:03}", i + 1));
            assert_eq!(doc.language, Language::Go);
        }
    }

    #[test]
    fn go_001_tls_insecure_skip_verify_and_safe_autofix() {
        let src = r#"package main
import "crypto/tls"
func f() *tls.Config {
    return &tls.Config{InsecureSkipVerify: true}
}
"#;
        let diags = run_go(src);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "GO-001");
        let fixed = apply_first_fix(src, &diags[0]);
        assert!(fixed.contains("InsecureSkipVerify: false"));
        assert!(run_go(&fixed).is_empty());
    }

    #[test]
    fn go_001_assignment_form_autofix() {
        let src = r#"package main
func f(cfg *tls.Config) {
    cfg.InsecureSkipVerify = true
}
"#;
        let diags = run_go(src);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "GO-001");
        let fixed = apply_first_fix(src, &diags[0]);
        assert!(fixed.contains("cfg.InsecureSkipVerify = false"));
        assert!(run_go(&fixed).is_empty());
    }

    #[test]
    fn go_002_shell_command_injection() {
        let bad = r#"package main
import "os/exec"
func f(user string) {
    _ = exec.Command("sh", "-c", "echo " + user)
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-002"));

        let good = r#"package main
import "os/exec"
func f() {
    _ = exec.Command("sh", "-c", "echo hello")
}
"#;
        assert!(run_go(good).iter().all(|d| d.rule_id != "GO-002"));
    }

    #[test]
    fn go_003_weak_hash_md5_sha1() {
        let bad = r#"package main
import (
    "crypto/md5"
    "crypto/sha1"
)
func f(b []byte) {
    _ = md5.Sum(b)
    _ = sha1.Sum(b)
}
"#;
        let diags = run_go(bad);
        assert_eq!(diags.iter().filter(|d| d.rule_id == "GO-003").count(), 2);

        let good = r#"package main
import "crypto/sha256"
func f(b []byte) {
    _ = sha256.Sum256(b)
}
"#;
        assert!(run_go(good).is_empty());
    }

    #[test]
    fn go_004_math_rand_for_secrets() {
        let bad = r#"package main
import "math/rand"
func generateToken() int64 {
    return rand.Int63()
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-004"));

        let good = r#"package main
import "math/rand"
func jitterMs() int {
    return rand.Intn(100)
}
"#;
        assert!(run_go(good).iter().all(|d| d.rule_id != "GO-004"));
    }

    #[test]
    fn go_005_sql_injection() {
        let bad = r#"package main
import "fmt"
func f(db *DB, id string) {
    _, _ = db.Query("SELECT * FROM users WHERE id = " + id)
    _, _ = db.Exec(fmt.Sprintf("DELETE FROM users WHERE id = %s", id))
}
"#;
        let diags = run_go(bad);
        assert_eq!(diags.iter().filter(|d| d.rule_id == "GO-005").count(), 2);

        let good = r#"package main
func f(db *DB, id string) {
    _, _ = db.Query("SELECT * FROM users WHERE id = $1", id)
}
"#;
        assert!(run_go(good).iter().all(|d| d.rule_id != "GO-005"));
    }

    #[test]
    fn go_006_http_listen_and_serve_no_timeout() {
        let bad = r#"package main
import "net/http"
func main() {
    _ = http.ListenAndServe(":8080", nil)
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-006"));
    }

    #[test]
    fn go_007_defer_in_loop() {
        let bad = r#"package main
import "os"
func f(paths []string) {
    for _, p := range paths {
        file, _ := os.Open(p)
        defer file.Close()
    }
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-007"));

        let good = r#"package main
import "os"
func f(paths []string) {
    for _, p := range paths {
        func() {
            file, _ := os.Open(p)
            defer file.Close()
        }()
    }
}
"#;
        assert!(run_go(good).iter().all(|d| d.rule_id != "GO-007"));
    }

    #[test]
    fn go_008_discarded_close_write_error() {
        let bad = r#"package main
func f(w Writer, c Closer) {
    _ = c.Close()
    _, _ = w.Write([]byte("hi"))
}
"#;
        let diags = run_go(bad);
        assert_eq!(diags.iter().filter(|d| d.rule_id == "GO-008").count(), 2);
    }

    #[test]
    fn go_009_quadratic_string_concat_in_loop() {
        let bad = r#"package main
func f(items []string) string {
    var out string
    for _, it := range items {
        out += it
    }
    return out
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-009"));

        let good_num = r#"package main
func f(nums []int) int {
    total := 0
    for _, n := range nums {
        total += 1
    }
    return total
}
"#;
        assert!(run_go(good_num).iter().all(|d| d.rule_id != "GO-009"));
    }

    #[test]
    fn go_010_time_after_in_for_select() {
        let bad = r#"package main
import "time"
func f(ch <-chan int) {
    for {
        select {
        case <-ch:
        case <-time.After(time.Second):
            return
        }
    }
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-010"));

        let good = r#"package main
import "time"
func f(ch <-chan int) {
    select {
    case <-ch:
    case <-time.After(time.Second):
    }
}
"#;
        assert!(run_go(good).iter().all(|d| d.rule_id != "GO-010"));
    }

    #[test]
    fn go_011_predictable_temp_path() {
        let bad = r#"package main
import "path/filepath"
func f() string {
    return filepath.Join("/tmp", "my-app.pid")
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-011"));
    }

    #[test]
    fn go_012_empty_err_check() {
        let bad = r#"package main
func f(err error) {
    if err != nil {
    }
}
"#;
        let diags = run_go(bad);
        assert!(diags.iter().any(|d| d.rule_id == "GO-012"));

        let good = r#"package main
func f(err error) error {
    if err != nil {
        return err
    }
    return nil
}
"#;
        assert!(run_go(good).iter().all(|d| d.rule_id != "GO-012"));
    }

    #[test]
    fn riffty_ignore_suppression_works() {
        let src = r#"package main
import "crypto/tls"
func f() *tls.Config {
    // riffty:ignore[GO-001]
    return &tls.Config{InsecureSkipVerify: true}
}
"#;
        assert!(run_go(src).is_empty());

        let src_inline = r#"package main
import "net/http"
func main() {
    _ = http.ListenAndServe(":8080", nil) // riffty:ignore
}
"#;
        assert!(run_go(src_inline).is_empty());
    }

    #[test]
    fn analyzer_port_determinism_and_latency() {
        let src = r#"package main
import (
    "crypto/md5"
    "crypto/tls"
    "net/http"
    "path/filepath"
)
func main() {
    _ = &tls.Config{InsecureSkipVerify: true}
    _ = md5.Sum([]byte("x"))
    _ = filepath.Join("/tmp", "fixed.tmp")
    _ = http.ListenAndServe(":8080", nil)
}
"#;
        let wf = WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/main.go"),
            relative_path: "main.go".to_string(),
            source: src.to_string(),
        };
        let analyzer = GoFastAnalyzer::default();
        let files = vec![wf];
        let req = AnalyzePassRequest {
            workspace_root: std::path::Path::new("/workspace"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };

        let t0 = Instant::now();
        let resp1 = analyzer.analyze_pass(&req).expect("pass 1");
        let elapsed = t0.elapsed();
        let resp2 = analyzer.analyze_pass(&req).expect("pass 2");

        assert_eq!(resp1.diagnostics, resp2.diagnostics);
        assert_eq!(resp1.diagnostics.len(), 4);
        assert_eq!(resp1.provenance.language, Language::Go);
        assert!(
            elapsed.as_millis() < 200,
            "Tier 1 Go analysis took too long: {elapsed:?}"
        );
    }

    #[test]
    fn custom_go_refaster_yaml_rule_executes_and_fixes() {
        let yaml = r#"
rules:
  - id: GO-CUSTOM-001
    language: go
    name: replace-ioutil-readall
    severity: warning
    applicability: safe
    message: "Replace deprecated ioutil.ReadAll with io.ReadAll"
    pattern: "ioutil.ReadAll($R)"
    replace: "io.ReadAll($R)"
    fix_title: "Use io.ReadAll"
"#;
        let rules = riffty_adapter_refaster::RefasterYamlRule::go_rules_from_str(yaml).unwrap();
        assert_eq!(rules.len(), 1);
        let analyzer = GoFastAnalyzer::with_refaster_rules(rules);
        let src = "package main\nfunc f(r Reader) { _, _ = ioutil.ReadAll(r) }\n";
        let wf = WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/main.go"),
            relative_path: "main.go".to_string(),
            source: src.to_string(),
        };
        let files = vec![wf];
        let req = AnalyzePassRequest {
            workspace_root: std::path::Path::new("/workspace"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let resp = analyzer.analyze_pass(&req).expect("refaster pass");
        let diag = resp
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "GO-CUSTOM-001")
            .expect("expected GO-CUSTOM-001 diagnostic");
        let fixed = apply_first_fix(src, diag);
        assert!(fixed.contains("io.ReadAll(r)"));
    }
}
