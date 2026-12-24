use ast_grep_language::{CSharp, LanguageExt};
use riffty_adapter_refaster::{RefasterYamlRule, evaluate_csharp_refaster_rules};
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

/// Documentation metadata for all built-in Tier 1 C# rules (used by `riffty explain` and SARIF).
pub fn csharp_fast_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "CS-001",
            name: "csharp-sec-tls-bypass",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Never disable TLS certificate validation (`ServerCertificateCustomValidationCallback` returning `true` or `DangerousAcceptAnyServerCertificateValidator`) (CWE-295).",
            rationale: "Unconditionally accepting server certificates disables TLS authentication and exposes connections to trivial Man-in-the-Middle attacks.",
            bad_example: "handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;",
            good_example: "using var handler = new HttpClientHandler(); // rely on OS/chain validation",
            reference_url: Some("https://cwe.mitre.org/data/definitions/295.html"),
        },
        RuleDoc {
            id: "CS-002",
            name: "csharp-sec-binary-formatter",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid `BinaryFormatter` instantiation or usage (CWE-502, unsafe deserialization).",
            rationale: "`BinaryFormatter` is inherently insecure and allows arbitrary code execution on untrusted input. Microsoft has obsoleted and disabled it in modern .NET. Use `System.Text.Json` or protobuf.",
            bad_example: "var bf = new BinaryFormatter();",
            good_example: "var obj = JsonSerializer.Deserialize<MyDto>(json);",
            reference_url: Some("https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide"),
        },
        RuleDoc {
            id: "CS-003",
            name: "csharp-sec-weak-hash",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Replace broken cryptographic hashes `MD5.Create()` / `SHA1.Create()` with `SHA256.Create()` (CWE-327).",
            rationale: "MD5 and SHA-1 suffer from practical collision attacks. Use SHA-256 or SHA-512 for integrity and security hashing.",
            bad_example: "using var hash = MD5.Create();",
            good_example: "using var hash = SHA256.Create();",
            reference_url: Some("https://cwe.mitre.org/data/definitions/327.html"),
        },
        RuleDoc {
            id: "CS-004",
            name: "csharp-sec-sql-injection",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid SQL string interpolation or concatenation in `SqlCommand` / `FromSqlRaw` (CWE-89).",
            rationale: "Building SQL statements with interpolated or concatenated user input enables SQL injection. Use parameterized queries (`SqlParameter` or `FromSqlInterpolated`).",
            bad_example: "var cmd = new SqlCommand($\"SELECT * FROM Users WHERE Name = '{name}'\", conn);",
            good_example: "var cmd = new SqlCommand(\"SELECT * FROM Users WHERE Name = @name\", conn);\ncmd.Parameters.AddWithValue(\"@name\", name);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/89.html"),
        },
        RuleDoc {
            id: "CS-005",
            name: "csharp-sec-command-injection",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid `Process.Start(\"cmd\"|\"sh\"|\"bash\", ...)` with dynamic arguments (CWE-78).",
            rationale: "Passing dynamic strings to a shell executable enables OS command injection. Invoke the target executable directly with `ProcessStartInfo.ArgumentList`.",
            bad_example: "Process.Start(\"bash\", $\"-c ls {userDir}\");",
            good_example: "var psi = new ProcessStartInfo(\"ls\");\npsi.ArgumentList.Add(userDir);\nProcess.Start(psi);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/78.html"),
        },
        RuleDoc {
            id: "CS-006",
            name: "csharp-sec-xxe-xml-resolver",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Disable external entity resolution (`XmlResolver = null`) on `XmlDocument` / `XmlTextReader` (CWE-611).",
            rationale: "Leaving `XmlResolver` enabled can permit XML External Entity (XXE) disclosure or SSRF attacks. Explicitly set `XmlResolver = null` or use `XmlReader.Create` with `DtdProcessing.Prohibit`.",
            bad_example: "var doc = new XmlDocument();\ndoc.LoadXml(xml);",
            good_example: "var doc = new XmlDocument { XmlResolver = null };\ndoc.LoadXml(xml);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/611.html"),
        },
        RuleDoc {
            id: "CS-007",
            name: "csharp-bug-async-void",
            language: Language::CSharp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `async void` methods; return `Task` so exceptions can be observed.",
            rationale: "Unhandled exceptions in `async void` methods cannot be caught by callers and crash the process via the SynchronizationContext or ThreadPool.",
            bad_example: "public async void ProcessOrderAsync() { await SaveAsync(); }",
            good_example: "public async Task ProcessOrderAsync() { await SaveAsync(); }",
            reference_url: Some("https://learn.microsoft.com/en-us/archive/msdn-magazine/2013/march/async-await-best-practices-in-asynchronous-programming"),
        },
        RuleDoc {
            id: "CS-008",
            name: "csharp-bug-sync-over-async",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid blocking `.Result` or `.Wait()` inside an `async` method (sync-over-async deadlock).",
            rationale: "Synchronously blocking on tasks inside `async` code causes thread-pool starvation and deadlocks under SynchronizationContexts. Use `await` instead.",
            bad_example: "public async Task<string> FetchAsync() { return GetDataAsync().Result; }",
            good_example: "public async Task<string> FetchAsync() { return await GetDataAsync(); }",
            reference_url: Some("https://learn.microsoft.com/en-us/aspnet/core/performance/performance-best-practices#do-not-block-asynchronous-execution"),
        },
        RuleDoc {
            id: "CS-009",
            name: "csharp-perf-httpclient-exhaustion",
            language: Language::CSharp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid instantiating `new HttpClient()` inside a loop or `using` block (socket exhaustion).",
            rationale: "Disposing `HttpClient` per request leaves sockets in `TIME_WAIT` and exhausts ephemeral ports under load. Reuse a shared `HttpClient` or inject `IHttpClientFactory`.",
            bad_example: "using var client = new HttpClient();\nawait client.GetStringAsync(url);",
            good_example: "private static readonly HttpClient SharedClient = new();",
            reference_url: Some("https://learn.microsoft.com/en-us/dotnet/fundamentals/networking/http/httpclient-guidelines"),
        },
        RuleDoc {
            id: "CS-010",
            name: "csharp-perf-quadratic-string-concat",
            language: Language::CSharp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid quadratic string concatenation (`s += ...`) inside a loop; use `StringBuilder`.",
            rationale: "Strings in .NET are immutable; concatenating in a loop allocates O(n^2) characters and triggers excessive GC pressure. Prefer `System.Text.StringBuilder`.",
            bad_example: "for (int i = 0; i < items.Length; i++) { output += items[i] + \",\"; }",
            good_example: "var sb = new StringBuilder();\nfor (int i = 0; i < items.Length; i++) { sb.Append(items[i]).Append(','); }",
            reference_url: Some("https://learn.microsoft.com/en-us/dotnet/standard/base-types/stringbuilder"),
        },
        RuleDoc {
            id: "CS-011",
            name: "csharp-rel-empty-catch",
            language: Language::CSharp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid empty `catch` blocks that silently swallow exceptions.",
            rationale: "Silently swallowing exceptions hides production failures, corrupts state, and defeats observability. Log, handle specifically, or rethrow.",
            bad_example: "try { DoWork(); } catch (Exception) { }",
            good_example: "try { DoWork(); } catch (Exception ex) { _logger.LogError(ex, \"Work failed\"); throw; }",
            reference_url: Some("https://learn.microsoft.com/en-us/dotnet/standard/exceptions/best-practices-for-exceptions"),
        },
        RuleDoc {
            id: "CS-012",
            name: "csharp-sec-insecure-random",
            language: Language::CSharp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `new Random()` in security/token/password contexts; use `RandomNumberGenerator` (CWE-338).",
            rationale: "`System.Random` is a predictable PRNG unsuitable for tokens, passwords, nonces, or keys. Use `System.Security.Cryptography.RandomNumberGenerator`.",
            bad_example: "var token = new Random().Next(100000, 999999).ToString();",
            good_example: "var token = RandomNumberGenerator.GetInt32(100000, 999999).ToString();",
            reference_url: Some("https://cwe.mitre.org/data/definitions/338.html"),
        },
    ]
}

#[derive(Default)]
pub struct CSharpFastAnalyzer {
    pub refaster_rules: Vec<RefasterYamlRule>,
}

impl CSharpFastAnalyzer {
    pub fn with_refaster_rules(refaster_rules: Vec<RefasterYamlRule>) -> Self {
        Self { refaster_rules }
    }
}

impl LanguageAnalyzerPort for CSharpFastAnalyzer {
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

            let mut file_diags = Vec::new();
            if !is_csharp_test_path(&wf.relative_path) {
                file_diags.extend(analyze_csharp_builtin(wf.file_id, &wf.source));
            }
            if !self.refaster_rules.is_empty() {
                file_diags.extend(evaluate_csharp_refaster_rules(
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
                language: Language::CSharp,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-c-sharp (in-process, 12 built-in rules + {} custom YAML rule(s))",
                    self.refaster_rules.len()
                )),
                degraded_reason: None,
                remediation_hint: Some(
                    "C# currently runs at Tier 1 (tree-sitter-c-sharp); Tier 2 semantic analysis (Roslyn sidecar) provides full symbol resolution.".to_string(),
                ),
            },
        })
    }
}

fn is_csharp_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/").to_ascii_lowercase();
    norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.ends_with("tests.cs")
        || norm.ends_with("test.cs")
        || norm.contains(".tests/")
        || norm.contains("/obj/")
        || norm.contains("/bin/")
        || norm.ends_with(".g.cs")
        || norm.ends_with(".designer.cs")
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

fn rule_name_for_id(rule_id: &str) -> &'static str {
    csharp_fast_rule_catalog()
        .iter()
        .find(|d| d.id == rule_id)
        .map(|d| d.name)
        .unwrap_or("csharp-builtin")
}

#[allow(clippy::too_many_arguments)]
fn push_diag(
    out: &mut Vec<Diagnostic>,
    line_index: &LineIndex,
    source: &str,
    file_id: FileId,
    rule_id: &str,
    severity: Severity,
    range: TextRange,
    message: impl Into<String>,
    fix: Option<Fix>,
) {
    if is_suppressed(line_index, source, range.start, rule_id) {
        return;
    }
    if out
        .iter()
        .any(|d| d.rule_id == rule_id && d.range == range)
    {
        return;
    }
    out.push(Diagnostic {
        rule_id: rule_id.to_string(),
        rule_name: rule_name_for_id(rule_id).to_string(),
        severity,
        file_id,
        range,
        message: message.into(),
        fix,
        type_proof: None,
    });
}

fn has_modifier_text<D: ast_grep_core::Doc>(
    node: &ast_grep_core::Node<'_, D>,
    modifier: &str,
) -> bool {
    for child in node.children() {
        if child.kind() == "modifier" && child.text().trim() == modifier {
            return true;
        }
        if child.text().trim() == modifier {
            return true;
        }
    }
    false
}

fn is_inside_async_callable<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    for anc in node.ancestors() {
        let k = anc.kind();
        if k == "method_declaration" || k == "local_function_statement" {
            return has_modifier_text(&anc, "async");
        }
        if k == "lambda_expression" || k == "anonymous_method_expression" {
            return anc.text().trim_start().starts_with("async");
        }
    }
    false
}

fn is_inside_loop<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    for anc in node.ancestors() {
        let k = anc.kind();
        if matches!(
            k.as_ref(),
            "for_statement" | "foreach_statement" | "while_statement" | "do_statement"
        ) {
            return true;
        }
        if matches!(
            k.as_ref(),
            "method_declaration" | "lambda_expression" | "anonymous_method_expression"
        ) {
            return false;
        }
    }
    false
}

fn is_inside_using<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    for anc in node.ancestors() {
        let k = anc.kind();
        if k == "using_statement" {
            return true;
        }
        if k == "local_declaration_statement" {
            let trimmed = anc.text();
            let t = trimmed.trim_start();
            if t.starts_with("using ") || t.starts_with("await using ") {
                return true;
            }
        }
        if matches!(
            k.as_ref(),
            "method_declaration" | "block" | "lambda_expression"
        ) {
            return false;
        }
    }
    false
}

fn is_dynamic_string_expr<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    match node.kind().as_ref() {
        "interpolated_string_expression" => true,
        "binary_expression" => {
            let text = node.text();
            if !text.contains('+') {
                return false;
            }
            // Flag concatenation unless every leaf operand is a pure string literal.
            let mut has_non_literal = false;
            for desc in node.dfs() {
                if matches!(
                    desc.kind().as_ref(),
                    "identifier"
                        | "member_access_expression"
                        | "invocation_expression"
                        | "element_access_expression"
                        | "interpolated_string_expression"
                ) {
                    has_non_literal = true;
                    break;
                }
            }
            has_non_literal
        }
        "invocation_expression" => {
            let t = node.text();
            t.starts_with("string.Format")
                || t.starts_with("String.Format")
                || t.starts_with("string.Concat")
                || t.starts_with("String.Concat")
        }
        _ => false,
    }
}

fn strip_csharp_string_quotes(raw: &str) -> Option<&str> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix("@\"").and_then(|s| s.strip_suffix('"')) {
        return Some(inner);
    }
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner);
    }
    None
}

fn is_shell_executable_literal(raw: &str) -> bool {
    let Some(val) = strip_csharp_string_quotes(raw) else {
        return false;
    };
    let lower = val.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "cmd"
            | "cmd.exe"
            | "sh"
            | "/bin/sh"
            | "bash"
            | "/bin/bash"
            | "zsh"
            | "/bin/zsh"
            | "powershell"
            | "powershell.exe"
            | "pwsh"
    )
}

fn is_pure_literal_expr<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    matches!(
        node.kind().as_ref(),
        "string_literal"
            | "verbatim_string_literal"
            | "raw_string_literal"
            | "integer_literal"
            | "real_literal"
            | "boolean_literal"
            | "character_literal"
            | "null_literal"
    )
}

fn rhs_returns_true_unconditionally(rhs_text: &str) -> bool {
    let compact: String = rhs_text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.ends_with("=>true")
        || compact.ends_with("=>{returntrue;}")
        || compact.contains("delegate{returntrue;}")
        || (compact.contains("=>") && compact.contains("returntrue;") && !compact.contains("false"))
}

fn has_security_context(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "apikey",
        "api_key",
        "secretkey",
        "nonce",
        "salt",
        "otp",
        "auth",
        "crypto",
        "session",
        "csrf",
        "reset",
        "verify",
        "pin",
        "bearer",
        "jwt",
        "key",
    ];
    KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn looks_like_string_accumulator_name(lhs: &str) -> bool {
    let lower = lhs.trim().to_ascii_lowercase();
    let ident = lower.rsplit('.').next().unwrap_or(&lower);
    matches!(
        ident,
        "s" | "str"
            | "out"
            | "output"
            | "result"
            | "res"
            | "text"
            | "txt"
            | "sql"
            | "query"
            | "html"
            | "xml"
            | "json"
            | "csv"
            | "msg"
            | "message"
            | "line"
            | "lines"
            | "buf"
            | "body"
            | "acc"
            | "report"
            | "log"
            | "path"
            | "url"
            | "uri"
            | "header"
            | "headers"
    ) || ident.contains("str")
        || ident.contains("text")
        || ident.contains("msg")
        || ident.contains("sql")
        || ident.contains("html")
        || ident.contains("csv")
        || ident.contains("output")
}

/// Runs all 12 built-in deterministic Tier 1 C# rules on a single file.
pub fn analyze_csharp_builtin(file_id: FileId, source: &str) -> Vec<Diagnostic> {
    let grep = CSharp.ast_grep(source);
    let root = grep.root();
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();

    for node in root.dfs() {
        let kind = node.kind();
        let r = node.range();
        let range = TextRange::new(r.start as u32, r.end as u32);

        match kind.as_ref() {
            // CS-001: DangerousAcceptAnyServerCertificateValidator
            "member_access_expression" => {
                let text = node.text();
                if text.ends_with(".DangerousAcceptAnyServerCertificateValidator") {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-001",
                        Severity::Error,
                        range,
                        "TLS certificate validation disabled via `DangerousAcceptAnyServerCertificateValidator` (CWE-295).",
                        None,
                    );
                }

                // CS-008: `.Result` inside an async method (not a method call like `.Result()`).
                if text.ends_with(".Result")
                    && node
                        .parent()
                        .map(|p| p.kind() != "invocation_expression")
                        .unwrap_or(true)
                    && is_inside_async_callable(&node)
                {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-008",
                        Severity::Error,
                        range,
                        "Blocking `.Result` access inside an `async` method can deadlock (sync-over-async); use `await` instead.",
                        None,
                    );
                }
            }

            // CS-001 (callback assignment), CS-004 (CommandText assignment), CS-010 (s += ... in loop)
            "assignment_expression" => {
                let Some(lhs) = node.field("left") else {
                    continue;
                };
                let Some(rhs) = node.field("right") else {
                    continue;
                };
                let lhs_text = lhs.text();
                let rhs_text = rhs.text();

                // CS-001: ServerCertificateCustomValidationCallback / ServerCertificateValidationCallback => true
                if (lhs_text.contains("ServerCertificateCustomValidationCallback")
                    || lhs_text.contains("ServerCertificateValidationCallback"))
                    && (rhs_text.contains("DangerousAcceptAnyServerCertificateValidator")
                        || rhs_returns_true_unconditionally(&rhs_text))
                {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-001",
                        Severity::Error,
                        range,
                        "TLS certificate validation callback unconditionally returns `true` (CWE-295).",
                        None,
                    );
                }

                // CS-004: cmd.CommandText = $"..." or "SELECT ..." + input
                if lhs_text.ends_with(".CommandText") && is_dynamic_string_expr(&rhs) {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-004",
                        Severity::Error,
                        range,
                        "Dynamic SQL assigned to `CommandText` via string interpolation or concatenation (CWE-89); use parameterized queries.",
                        None,
                    );
                }

                // CS-010: quadratic string concatenation `s += ...` inside a loop
                let is_plus_eq = node.children().any(|c| c.text() == "+=");
                if is_plus_eq && is_inside_loop(&node) {
                    let rhs_is_stringy = matches!(
                        rhs.kind().as_ref(),
                        "string_literal"
                            | "verbatim_string_literal"
                            | "raw_string_literal"
                            | "interpolated_string_expression"
                    ) || rhs_text.contains(".ToString(")
                        || (rhs.kind() == "binary_expression"
                            && (rhs_text.contains('"') || rhs_text.contains("$\"")));
                    let rhs_is_numeric = matches!(
                        rhs.kind().as_ref(),
                        "integer_literal" | "real_literal"
                    );
                    if rhs_is_stringy
                        || (!rhs_is_numeric && looks_like_string_accumulator_name(&lhs_text))
                    {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-010",
                            Severity::Warning,
                            range,
                            "Quadratic string concatenation (`+=`) inside a loop; prefer `StringBuilder` to avoid O(n^2) allocations.",
                            None,
                        );
                    }
                }
            }

            // CS-002 (BinaryFormatter), CS-004 (new SqlCommand), CS-006 (XmlDocument/XmlTextReader),
            // CS-009 (new HttpClient in loop/using), CS-012 (new Random in security context)
            "object_creation_expression" => {
                let Some(ty_node) = node.field("type") else {
                    continue;
                };
                let ty_text = ty_node.text();
                let simple_ty = ty_text.rsplit('.').next().unwrap_or(&ty_text).trim();

                // CS-002: BinaryFormatter
                if simple_ty == "BinaryFormatter" {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-002",
                        Severity::Error,
                        range,
                        "Unsafe deserialization: `BinaryFormatter` is banned (CWE-502). Use `System.Text.Json` or a schema-validated serializer.",
                        None,
                    );
                }

                // CS-004: new SqlCommand($"...", ...) or new SqlCommand("..." + x, ...)
                if matches!(
                    simple_ty,
                    "SqlCommand" | "SqliteCommand" | "NpgsqlCommand" | "MySqlCommand"
                ) && let Some(arg_list) = node.field("arguments")
                {
                    let first_arg = arg_list.children().find(|c| c.kind() == "argument");
                    if let Some(arg) = first_arg {
                        let expr = arg
                            .children()
                            .find(|c| c.is_named())
                            .unwrap_or_else(|| arg.clone());
                        if is_dynamic_string_expr(&expr) {
                            push_diag(
                                &mut out,
                                &line_index,
                                source,
                                file_id,
                                "CS-004",
                                Severity::Error,
                                range,
                                format!(
                                    "Potential SQL injection in `new {simple_ty}(...)` with interpolated or concatenated SQL (CWE-89); use `SqlParameter`."
                                ),
                                None,
                            );
                        }
                    }
                }

                // CS-006: XmlDocument / XmlTextReader without XmlResolver = null
                if simple_ty == "XmlDocument" || simple_ty == "XmlTextReader" {
                    let node_text = node.text();
                    let has_inline_null_resolver = node_text
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>()
                        .contains("XmlResolver=null");
                    let has_enclosing_null_resolver = node
                        .ancestors()
                        .find(|a| {
                            matches!(
                                a.kind().as_ref(),
                                "block" | "method_declaration" | "compilation_unit"
                            )
                        })
                        .map(|scope| {
                            scope
                                .text()
                                .chars()
                                .filter(|c| !c.is_whitespace())
                                .collect::<String>()
                                .contains(".XmlResolver=null")
                        })
                        .unwrap_or(false);
                    if !has_inline_null_resolver && !has_enclosing_null_resolver {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-006",
                            Severity::Error,
                            range,
                            format!(
                                "`{simple_ty}` instantiated without setting `XmlResolver = null` (CWE-611 XXE risk)."
                            ),
                            None,
                        );
                    }
                }

                // CS-009: new HttpClient() inside loop or using block
                if simple_ty == "HttpClient" && (is_inside_loop(&node) || is_inside_using(&node)) {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-009",
                        Severity::Warning,
                        range,
                        "`new HttpClient()` instantiated inside a loop or `using` block causes socket exhaustion; reuse a singleton or `IHttpClientFactory`.",
                        None,
                    );
                }

                // CS-012: new Random() in security/token/password context
                if simple_ty == "Random" {
                    let enclosing_context = node
                        .ancestors()
                        .find(|a| {
                            matches!(
                                a.kind().as_ref(),
                                "method_declaration"
                                    | "local_function_statement"
                                    | "constructor_declaration"
                                    | "property_declaration"
                                    | "field_declaration"
                            )
                        })
                        .or_else(|| {
                            node.ancestors().find(|a| {
                                matches!(
                                    a.kind().as_ref(),
                                    "local_declaration_statement" | "class_declaration"
                                )
                            })
                        })
                        .map(|a| a.text().into_owned())
                        .unwrap_or_else(|| {
                            line_index
                                .line_slice(source, line_index.line_of(range.start))
                                .to_string()
                        });
                    if has_security_context(&enclosing_context) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-012",
                            Severity::Warning,
                            range,
                            "Predictable `new Random()` used in security/token/password context (CWE-338); use `RandomNumberGenerator`.",
                            None,
                        );
                    }
                }
            }

            // CS-002 target-typed `BinaryFormatter bf = new();`
            "variable_declaration" => {
                if let Some(ty_node) = node.field("type") {
                    let ty_text = ty_node.text();
                    let simple_ty = ty_text.rsplit('.').next().unwrap_or(&ty_text).trim();
                    if simple_ty == "BinaryFormatter"
                        && !node.text().contains("new BinaryFormatter")
                        && !node.text().contains("new System.")
                    {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-002",
                            Severity::Error,
                            range,
                            "Unsafe deserialization: `BinaryFormatter` is banned (CWE-502). Use `System.Text.Json` or a schema-validated serializer.",
                            None,
                        );
                    }
                }
            }

            // CS-003 (MD5.Create/SHA1.Create), CS-004 (FromSqlRaw), CS-005 (Process.Start), CS-008 (.Wait())
            "invocation_expression" => {
                let Some(callee) = node.field("function") else {
                    continue;
                };
                let callee_text = callee.text();
                let callee_compact: String =
                    callee_text.chars().filter(|c| !c.is_whitespace()).collect();
                let args: Vec<_> = node
                    .field("arguments")
                    .map(|al| {
                        al.children()
                            .filter(|c| c.kind() == "argument")
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();

                // CS-003: MD5.Create() / SHA1.Create() -> SHA256.Create() (Safe autofix)
                let weak_hash_replacement = if args.is_empty() {
                    match callee_compact.as_str() {
                        "MD5.Create" | "SHA1.Create" => Some("SHA256.Create()"),
                        "System.Security.Cryptography.MD5.Create"
                        | "System.Security.Cryptography.SHA1.Create" => {
                            Some("System.Security.Cryptography.SHA256.Create()")
                        }
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(replacement) = weak_hash_replacement {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-003",
                        Severity::Error,
                        range,
                        format!(
                            "Weak cryptographic hash `{callee_compact}()` (CWE-327); replace with `{replacement}`."
                        ),
                        Some(Fix {
                            title: format!("Replace with `{replacement}`"),
                            applicability: Applicability::Safe,
                            edits: vec![Edit {
                                range,
                                replacement: replacement.to_string(),
                            }],
                            required_imports: Vec::new(),
                        }),
                    );
                }

                // CS-004: FromSqlRaw / ExecuteSqlRaw / ExecuteSqlRawAsync with interpolated/concatenated SQL
                if (callee_compact.ends_with(".FromSqlRaw")
                    || callee_compact.ends_with(".ExecuteSqlRaw")
                    || callee_compact.ends_with(".ExecuteSqlRawAsync"))
                    && let Some(first_arg) = args.first()
                {
                    let expr = first_arg
                        .children()
                        .find(|c| c.is_named())
                        .unwrap_or_else(|| first_arg.clone());
                    if is_dynamic_string_expr(&expr) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-004",
                            Severity::Error,
                            range,
                            "Potential SQL injection in `FromSqlRaw`/`ExecuteSqlRaw` with interpolated or concatenated SQL (CWE-89); use `FromSqlInterpolated` or parameters.",
                            None,
                        );
                    }
                }

                // CS-005: Process.Start("cmd"|"sh"|"bash", dynamicArg)
                if (callee_compact == "Process.Start" || callee_compact.ends_with(".Process.Start"))
                    && args.len() >= 2
                {
                    let first_expr = args[0]
                        .children()
                        .find(|c| c.is_named())
                        .unwrap_or_else(|| args[0].clone());
                    let second_expr = args[1]
                        .children()
                        .find(|c| c.is_named())
                        .unwrap_or_else(|| args[1].clone());
                    if is_shell_executable_literal(&first_expr.text())
                        && !is_pure_literal_expr(&second_expr)
                    {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-005",
                            Severity::Error,
                            range,
                            "OS command injection risk: `Process.Start` invokes a shell with dynamic arguments (CWE-78); use `ProcessStartInfo.ArgumentList`.",
                            None,
                        );
                    }
                }

                // CS-008: `.Wait()` inside an `async` method
                if callee_compact.ends_with(".Wait") && is_inside_async_callable(&node) {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CS-008",
                        Severity::Error,
                        range,
                        "Blocking `.Wait()` call inside an `async` method can deadlock (sync-over-async); use `await` instead.",
                        None,
                    );
                }
            }

            // CS-007: `async void` method declaration
            "method_declaration" | "local_function_statement" => {
                if has_modifier_text(&node, "async") {
                    let returns_void = node
                        .field("returns")
                        .or_else(|| node.field("type"))
                        .map(|t| t.text().trim() == "void")
                        .unwrap_or(false);
                    if returns_void {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-007",
                            Severity::Warning,
                            range,
                            "Avoid `async void` methods because exceptions cannot be observed and crash the process; return `Task` instead.",
                            None,
                        );
                    }
                }
            }

            // CS-011: empty catch block swallowing exceptions
            "catch_clause" => {
                if let Some(body) = node.field("body") {
                    let has_statement = body.children().any(|c| {
                        c.is_named() && c.kind() != "comment"
                    });
                    if !has_statement {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CS-011",
                            Severity::Warning,
                            range,
                            "Empty `catch` block silently swallows exceptions; log, handle, or rethrow.",
                            None,
                        );
                    }
                }
            }

            _ => {}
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
    use super::*;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    use riffty_core::WorkspaceFile;

    fn run_one(src: &str) -> Vec<Diagnostic> {
        let analyzer = CSharpFastAnalyzer::default();
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/tmp/Program.cs"),
            relative_path: "src/Program.cs".to_string(),
            source: src.to_string(),
        }];
        let req = AnalyzePassRequest {
            workspace_root: Path::new("/tmp"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        analyzer.analyze_pass(&req).unwrap().diagnostics
    }

    #[test]
    fn catalog_has_12_rules() {
        assert_eq!(csharp_fast_rule_catalog().len(), 12);
    }

    #[test]
    fn cs001_detects_tls_bypass() {
        let src = r#"
using System.Net.Http;
class Net {
    void Connect() {
        var h1 = new HttpClientHandler();
        h1.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        var h2 = new HttpClientHandler();
        h2.ServerCertificateCustomValidationCallback = (_, _, _, _) => true;
    }
}
"#;
        let diags = run_one(src);
        let cs001: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-001").collect();
        assert!(cs001.len() >= 2, "expected >= 2 CS-001, got {diags:?}");
    }

    #[test]
    fn cs002_detects_binary_formatter() {
        let src = r#"
using System.Runtime.Serialization.Formatters.Binary;
class Ser {
    object Load(System.IO.Stream s) {
        var bf = new BinaryFormatter();
        return bf.Deserialize(s);
    }
}
"#;
        let diags = run_one(src);
        assert!(diags.iter().any(|d| d.rule_id == "CS-002"), "{diags:?}");
    }

    #[test]
    fn cs003_detects_and_safely_autofixes_md5_and_sha1() {
        let src = r#"
using System.Security.Cryptography;
class Crypto {
    void Hash() {
        using var a = MD5.Create();
        using var b = SHA1.Create();
    }
}
"#;
        let diags = run_one(src);
        let cs003: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-003").collect();
        assert_eq!(cs003.len(), 2, "{diags:?}");
        for d in &cs003 {
            let fix = d.fix.as_ref().expect("CS-003 must provide Safe fix");
            assert_eq!(fix.applicability, Applicability::Safe);
            assert_eq!(fix.edits.len(), 1);
            assert_eq!(fix.edits[0].replacement, "SHA256.Create()");
        }
        // Apply edits bottom-to-top and verify zero remaining CS-003 findings.
        let mut fixed = src.to_string();
        for d in cs003.iter().rev() {
            let e = &d.fix.as_ref().unwrap().edits[0];
            fixed.replace_range(
                e.range.start.0 as usize..e.range.end.0 as usize,
                &e.replacement,
            );
        }
        assert!(fixed.contains("using var a = SHA256.Create();"));
        assert!(fixed.contains("using var b = SHA256.Create();"));
        assert!(run_one(&fixed).iter().all(|d| d.rule_id != "CS-003"));
    }

    #[test]
    fn cs004_detects_sql_injection() {
        let src = r#"
class Repo {
    void Query(string name, SqlConnection conn, DbContext db) {
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE Name = '{name}'", conn);
        var rows = db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + name + "'");
    }
}
"#;
        let diags = run_one(src);
        let cs004: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-004").collect();
        assert_eq!(cs004.len(), 2, "{diags:?}");
    }

    #[test]
    fn cs005_detects_command_injection() {
        let src = r#"
using System.Diagnostics;
class Runner {
    void Exec(string arg) {
        Process.Start("bash", $"-c echo {arg}");
        Process.Start("cmd", "/c " + arg);
        Process.Start("bash", "-c echo safe");
    }
}
"#;
        let diags = run_one(src);
        let cs005: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-005").collect();
        assert_eq!(cs005.len(), 2, "{diags:?}");
    }

    #[test]
    fn cs006_detects_xxe_without_null_resolver() {
        let bad = r#"
using System.Xml;
class Parser {
    void Parse(string xml) {
        var doc = new XmlDocument();
        doc.LoadXml(xml);
    }
}
"#;
        let good = r#"
using System.Xml;
class Parser {
    void Parse(string xml) {
        var doc = new XmlDocument { XmlResolver = null };
        doc.LoadXml(xml);
    }
}
"#;
        assert!(run_one(bad).iter().any(|d| d.rule_id == "CS-006"));
        assert!(run_one(good).iter().all(|d| d.rule_id != "CS-006"));
    }

    #[test]
    fn cs007_detects_async_void() {
        let src = r#"
using System.Threading.Tasks;
class Worker {
    public async void FireAndForget() { await Task.Delay(1); }
    public async Task ProperAsync() { await Task.Delay(1); }
}
"#;
        let diags = run_one(src);
        let cs007: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-007").collect();
        assert_eq!(cs007.len(), 1, "{diags:?}");
    }

    #[test]
    fn cs008_detects_sync_over_async() {
        let src = r#"
using System.Threading.Tasks;
class Service {
    public async Task<string> BadAsync(Task<string> t) {
        t.Wait();
        return t.Result;
    }
    public string SyncMethod(Task<string> t) {
        return t.Result;
    }
}
"#;
        let diags = run_one(src);
        let cs008: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-008").collect();
        assert_eq!(cs008.len(), 2, "{diags:?}");
    }

    #[test]
    fn cs009_detects_httpclient_in_loop_and_using() {
        let src = r#"
using System.Net.Http;
class Api {
    private static readonly HttpClient Shared = new HttpClient();
    void Fetch(string[] urls) {
        using var c1 = new HttpClient();
        for (int i = 0; i < urls.Length; i++) {
            var c2 = new HttpClient();
        }
    }
}
"#;
        let diags = run_one(src);
        let cs009: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-009").collect();
        assert_eq!(cs009.len(), 2, "{diags:?}");
    }

    #[test]
    fn cs010_detects_quadratic_string_concat_in_loop() {
        let src = r#"
class Builder {
    string Join(string[] items) {
        string output = "";
        int sum = 0;
        for (int i = 0; i < items.Length; i++) {
            output += items[i] + ",";
            sum += 1;
        }
        return output;
    }
}
"#;
        let diags = run_one(src);
        let cs010: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-010").collect();
        assert_eq!(cs010.len(), 1, "{diags:?}");
    }

    #[test]
    fn cs011_detects_empty_catch() {
        let src = r#"
using System;
class Safe {
    void Run() {
        try { Work(); } catch (Exception) { }
        try { Work(); } catch (Exception ex) { Console.WriteLine(ex); }
    }
    void Work() {}
}
"#;
        let diags = run_one(src);
        let cs011: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-011").collect();
        assert_eq!(cs011.len(), 1, "{diags:?}");
    }

    #[test]
    fn cs012_detects_insecure_random_in_security_context() {
        let src = r#"
using System;
class Auth {
    string GenerateResetToken() {
        var rng = new Random();
        return rng.Next(100000, 999999).ToString();
    }
    int RollDice() {
        var dice = new Random();
        return dice.Next(1, 7);
    }
}
"#;
        let diags = run_one(src);
        let cs012: Vec<_> = diags.iter().filter(|d| d.rule_id == "CS-012").collect();
        assert_eq!(cs012.len(), 1, "{diags:?}");
    }

    #[test]
    fn riffty_ignore_suppresses_diagnostics() {
        let src = r#"
using System.Security.Cryptography;
class Crypto {
    void Hash() {
        using var a = MD5.Create(); // riffty:ignore[CS-003]
        // riffty:ignore
        using var b = SHA1.Create();
    }
}
"#;
        let diags = run_one(src);
        assert!(diags.is_empty(), "expected all suppressed, got {diags:?}");
    }

    #[test]
    fn determinism_and_sub_50ms_latency() {
        let src = r#"
using System;
using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Xml;

class Stress {
    public async void Run(string name, Task<string> t) {
        using var h = MD5.Create();
        var doc = new XmlDocument();
        using var client = new HttpClient();
        var cmd = new SqlCommand($"SELECT * FROM T WHERE X = '{name}'", null);
        Process.Start("sh", $"-c {name}");
        var v = t.Result;
        string output = "";
        for (int i = 0; i < 10; i++) { output += v + ","; }
        try { doc.LoadXml(output); } catch (Exception) { }
    }
}
"#;
        let first = run_one(src);
        let start = Instant::now();
        for _ in 0..10 {
            let next = run_one(src);
            assert_eq!(first, next, "analysis must be 100% deterministic");
        }
        let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / 10.0;
        assert!(
            avg_ms < 50.0,
            "Tier 1 C# analysis too slow: {avg_ms:.2}ms/pass"
        );
    }

    #[test]
    fn refaster_yaml_rule_executes_and_produces_safe_fix() {
        let yaml = r#"
rules:
  - id: CS-YAML-001
    language: csharp
    name: csharp-avoid-sha1-managed
    severity: error
    applicability: safe
    message: "Replace obsolete SHA1Managed with SHA256.Create()."
    pattern: "new SHA1Managed()"
    replace: "SHA256.Create()"
"#;
        let rules = RefasterYamlRule::csharp_rules_from_str(yaml).unwrap();
        assert_eq!(rules.len(), 1);
        let analyzer = CSharpFastAnalyzer::with_refaster_rules(rules);
        let src = "using System.Security.Cryptography;\nclass C { void F() { var h = new SHA1Managed(); } }\n";
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/tmp/Crypto.cs"),
            relative_path: "src/Crypto.cs".to_string(),
            source: src.to_string(),
        }];
        let req = AnalyzePassRequest {
            workspace_root: Path::new("/tmp"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let resp = analyzer.analyze_pass(&req).unwrap();
        let hit = resp
            .diagnostics
            .iter()
            .find(|d| d.rule_id == "CS-YAML-001")
            .expect("expected CS-YAML-001 from Refaster YAML");
        let fix = hit.fix.as_ref().expect("expected Safe fix");
        assert_eq!(fix.applicability, Applicability::Safe);
        assert_eq!(fix.edits[0].replacement, "SHA256.Create()");
    }
}
