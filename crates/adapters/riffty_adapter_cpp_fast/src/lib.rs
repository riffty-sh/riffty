use std::collections::HashSet;

use ast_grep_core::Node;
use ast_grep_language::{Cpp, LanguageExt};
use riffty_adapter_refaster::{RefasterYamlRule, evaluate_cpp_refaster_rules};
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

/// Documentation metadata for all built-in Tier 1 C++ rules (used by `riffty explain` and SARIF).
pub fn cpp_fast_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "CPP-001",
            name: "cpp-sec-banned-gets",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Never call `gets(...)`; it performs unbounded buffer writes (CWE-242).",
            rationale: "`gets` was removed from C11/C++14 because it provides no bounds parameter and trivially causes stack buffer overflows. Use `std::getline` or `std::fgets`.",
            bad_example: "char buf[64];\ngets(buf);",
            good_example: "std::string line;\nstd::getline(std::cin, line);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/242.html"),
        },
        RuleDoc {
            id: "CPP-002",
            name: "cpp-sec-unbounded-strcpy-strcat",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid unbounded `strcpy`/`strcat` calls; prefer `std::string` or bounded copies (CWE-120).",
            rationale: "`strcpy` and `strcat` do not check destination buffer capacity, leading to heap or stack buffer overflows. Use `std::string` or explicit length-checked copies.",
            bad_example: "char dst[32];\nstrcpy(dst, user_input);",
            good_example: "std::string dst(user_input);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/120.html"),
        },
        RuleDoc {
            id: "CPP-003",
            name: "cpp-sec-unbounded-sprintf",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid unbounded `sprintf`/`vsprintf`; use `std::snprintf` or `std::format` (CWE-120).",
            rationale: "`sprintf` and `vsprintf` write formatted output without knowing the destination buffer size, enabling buffer overflows. Use `std::snprintf` or C++20 `std::format`.",
            bad_example: "char buf[64];\nsprintf(buf, \"%s\", name);",
            good_example: "char buf[64];\nstd::snprintf(buf, sizeof(buf), \"%s\", name);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/120.html"),
        },
        RuleDoc {
            id: "CPP-004",
            name: "cpp-sec-command-injection-system-popen",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid `system(...)` and `popen(...)` shell invocation sinks (CWE-78).",
            rationale: "`system` and `popen` pass commands through `/bin/sh -c` or `cmd.exe`, enabling OS command injection whenever untrusted data reaches the command string. Use `posix_spawn`/`execve` with discrete argument arrays.",
            bad_example: "std::system(cmd.c_str());",
            good_example: "posix_spawn(&pid, \"/usr/bin/env\", nullptr, nullptr, argv, environ);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/78.html"),
        },
        RuleDoc {
            id: "CPP-005",
            name: "cpp-sec-weak-prng-rand",
            language: Language::Cpp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `rand()`/`srand()` weak PRNG; use `<random>` or OS CSPRNG (CWE-338).",
            rationale: "C `rand()` is a predictable linear congruential generator with poor statistical quality and zero cryptographic security. Use `std::random_device` / CSPRNG (`RAND_bytes`, `getrandom`) for security tokens or `std::mt19937_64` for simulations.",
            bad_example: "srand(time(nullptr));\nint token = rand();",
            good_example: "unsigned char buf[32];\nRAND_bytes(buf, sizeof(buf));",
            reference_url: Some("https://cwe.mitre.org/data/definitions/338.html"),
        },
        RuleDoc {
            id: "CPP-006",
            name: "cpp-sec-weak-hash-md5-sha1",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Avoid weak MD5/SHA-1 cryptographic hashes (`EVP_md5`, `EVP_sha1`, `MD5`, `SHA1`) (CWE-327).",
            rationale: "MD5 and SHA-1 are cryptographically broken and vulnerable to practical collision attacks. Migrate to `EVP_sha256()` or SHA-3.",
            bad_example: "const EVP_MD* md = EVP_md5();",
            good_example: "const EVP_MD* md = EVP_sha256();",
            reference_url: Some("https://cwe.mitre.org/data/definitions/327.html"),
        },
        RuleDoc {
            id: "CPP-007",
            name: "cpp-mem-raw-new-delete",
            language: Language::Cpp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid raw owning `new`/`delete`; prefer RAII smart pointers (`std::make_unique`, `std::make_shared`) (CWE-401).",
            rationale: "Manual `new`/`delete` is error-prone under exceptions and early returns, causing memory leaks and double-frees. Prefer `std::make_unique<T>(...)` or stack allocation.",
            bad_example: "auto* p = new Widget();\ndelete p;",
            good_example: "auto p = std::make_unique<Widget>();",
            reference_url: Some("https://cwe.mitre.org/data/definitions/401.html"),
        },
        RuleDoc {
            id: "CPP-008",
            name: "cpp-mem-reinterpret-cast",
            language: Language::Cpp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `reinterpret_cast`; type punning risks strict-aliasing UB and alignment faults (CWE-704).",
            rationale: "`reinterpret_cast` bypasses C++ type safety and frequently violates strict-aliasing rules. Prefer `std::bit_cast` (C++20), `std::memcpy`, or `static_cast`.",
            bad_example: "auto* f = reinterpret_cast<float*>(&bits);",
            good_example: "float f = std::bit_cast<float>(bits);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/704.html"),
        },
        RuleDoc {
            id: "CPP-009",
            name: "cpp-mem-memcpy-memset-sizeof-ptr",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Suspicious `sizeof(ptr)` passed as byte count to `memcpy`/`memset`/`memmove` (CWE-467).",
            rationale: "Passing `sizeof(ptr)` where `ptr` is a pointer computes the pointer width (4 or 8 bytes) instead of the pointee buffer size, causing partial zeroing or truncation. Pass `sizeof(*ptr)` or the explicit element count.",
            bad_example: "void clear(char* buf) {\n    std::memset(buf, 0, sizeof(buf));\n}",
            good_example: "void clear(char* buf, std::size_t len) {\n    std::memset(buf, 0, len);\n}",
            reference_url: Some("https://cwe.mitre.org/data/definitions/467.html"),
        },
        RuleDoc {
            id: "CPP-010",
            name: "cpp-rel-empty-catch",
            language: Language::Cpp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid empty `catch (...) {}` blocks that silently swallow exceptions (CWE-390).",
            rationale: "Swallowing exceptions without logging, recovery, or rethrowing hides failure states and corrupts invariants.",
            bad_example: "try { work(); } catch (...) {}",
            good_example: "try { work(); } catch (const std::exception& e) { log_error(e.what()); throw; }",
            reference_url: Some("https://cwe.mitre.org/data/definitions/390.html"),
        },
        RuleDoc {
            id: "CPP-011",
            name: "cpp-sec-hardcoded-secret",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid hardcoded secrets, passwords, or API keys in source literals (CWE-798).",
            rationale: "Embedding credentials in C++ source compiles secrets directly into binaries and version control history. Load secrets from environment variables or a secret manager.",
            bad_example: "const char* api_key = \"sk_live_99481234567890abcdef\";",
            good_example: "const char* api_key = std::getenv(\"API_KEY\");",
            reference_url: Some("https://cwe.mitre.org/data/definitions/798.html"),
        },
        RuleDoc {
            id: "CPP-012",
            name: "cpp-sec-format-string-non-literal",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Format string passed to `printf`/`fprintf`/`snprintf`/`syslog` is not a string literal (CWE-134).",
            rationale: "Passing a non-literal variable directly as a format string allows format-specifier injection (`%n`, `%x`), leading to information disclosure or arbitrary memory writes. Use `printf(\"%s\", msg)`.",
            bad_example: "printf(user_msg);",
            good_example: "printf(\"%s\", user_msg);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/134.html"),
        },
    ]
}

#[derive(Default)]
pub struct CppFastAnalyzer {
    pub refaster_rules: Vec<RefasterYamlRule>,
}

impl CppFastAnalyzer {
    pub fn with_refaster_rules(refaster_rules: Vec<RefasterYamlRule>) -> Self {
        Self { refaster_rules }
    }
}

impl LanguageAnalyzerPort for CppFastAnalyzer {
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

            let mut file_diags = Vec::new();
            if !is_cpp_vendor_or_generated_path(&wf.relative_path) {
                file_diags.extend(analyze_cpp_builtin(wf.file_id, &wf.source));
            }
            if !self.refaster_rules.is_empty() {
                file_diags.extend(evaluate_cpp_refaster_rules(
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
                language: Language::Cpp,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-cpp (in-process, 12 built-in rules + {} custom YAML rule(s))",
                    self.refaster_rules.len()
                )),
                degraded_reason: None,
                remediation_hint: Some(
                    "C++ currently runs at Tier 1 (tree-sitter-cpp); Tier 2 semantic analysis (riffty-cpp-runner via LLVM/Clang) is available when configured."
                        .to_string(),
                ),
            },
        })
    }
}

pub fn is_cpp_vendor_or_generated_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm.contains("/third_party/")
        || norm.starts_with("third_party/")
        || norm.contains("/vendor/")
        || norm.starts_with("vendor/")
        || norm.contains("/build/")
        || norm.starts_with("build/")
        || norm.contains("/cmake-build-")
        || norm.ends_with(".pb.cc")
        || norm.ends_with(".pb.h")
}

fn is_suppressed(line_index: &LineIndex, source: &str, start: ByteOffset, rule_id: &str) -> bool {
    let line = line_index.line_of(start);
    let check_line = |l: u32| -> bool {
        let text = line_index.line_slice(source, l);
        let rest = if let Some(pos) = text.find("riffty:") {
            &text[pos + "riffty:".len()..]
        } else if let Some(pos) = text.find("sealdag:") {
            &text[pos + "sealdag:".len()..]
        } else {
            return false;
        };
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

fn callee_tail(func_text: &str) -> &str {
    let trimmed = func_text.trim();
    let after_scope = trimmed.rsplit("::").next().unwrap_or(trimmed);
    let after_arrow = after_scope.rsplit("->").next().unwrap_or(after_scope);
    let after_dot = after_arrow.rsplit('.').next().unwrap_or(after_arrow);
    after_dot.trim()
}

fn collect_call_args<'a, D: ast_grep_core::Doc>(call: &Node<'a, D>) -> Vec<Node<'a, D>> {
    let Some(args) = call.field("arguments") else {
        return Vec::new();
    };
    args.children()
        .filter(|c| c.is_named() && c.kind() != "comment")
        .collect()
}

fn is_cpp_string_literal_node<D: ast_grep_core::Doc>(node: &Node<'_, D>) -> bool {
    matches!(
        node.kind().as_ref(),
        "string_literal" | "raw_string_literal" | "concatenated_string"
    )
}

fn unquote_cpp_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    // Strip optional encoding prefix (L, u8, u, U)
    let without_prefix = if let Some(rest) = trimmed.strip_prefix("u8") {
        rest
    } else if let Some(rest) = trimmed
        .strip_prefix('L')
        .or_else(|| trimmed.strip_prefix('u'))
        .or_else(|| trimmed.strip_prefix('U'))
    {
        rest
    } else {
        trimmed
    };
    if let Some(after_r) = without_prefix.strip_prefix("R\"") {
        let open_paren = after_r.find('(')?;
        let delim = &after_r[..open_paren];
        let body_and_close = &after_r[open_paren + 1..];
        let close_marker = format!("){delim}\"");
        let body = body_and_close.strip_suffix(&close_marker)?;
        return Some(body.to_string());
    }
    if without_prefix.len() >= 2
        && without_prefix.starts_with('"')
        && without_prefix.ends_with('"')
    {
        return Some(without_prefix[1..without_prefix.len() - 1].to_string());
    }
    None
}

fn looks_like_secret_name(ident: &str) -> bool {
    let lower = ident.to_ascii_lowercase();
    let tail = lower.rsplit("::").next().unwrap_or(&lower);
    let tail = tail.rsplit('.').next().unwrap_or(tail);
    let tail = tail.rsplit("->").next().unwrap_or(tail);
    let keywords = [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "auth_token",
        "bearer_token",
        "client_secret",
        "jwt_secret",
    ];
    keywords.iter().any(|k| tail.contains(k))
}

fn looks_like_placeholder_secret(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    if lower.len() < 8 {
        return true;
    }
    lower.contains("changeme")
        || lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("your_")
        || lower.contains("replace_me")
        || lower.starts_with('<')
        || lower.chars().all(|c| c == '*' || c == 'x' || c == 'X')
}

fn enclosing_pointer_vars<D: ast_grep_core::Doc>(node: &Node<'_, D>) -> HashSet<String> {
    let mut ptrs = HashSet::new();
    let mut cur = node.parent();
    while let Some(p) = cur {
        if p.kind() == "function_definition" {
            for desc in p.dfs() {
                if desc.kind() == "pointer_declarator" {
                    for sub in desc.dfs() {
                        if sub.kind() == "identifier" {
                            ptrs.insert(sub.text().to_string());
                            break;
                        }
                    }
                }
            }
            break;
        }
        cur = p.parent();
    }
    ptrs
}

fn rule_name_for(rule_id: &str) -> String {
    cpp_fast_rule_catalog()
        .iter()
        .find(|d| d.id == rule_id)
        .map(|d| d.name.to_string())
        .unwrap_or_else(|| rule_id.to_ascii_lowercase())
}

fn push_diag(
    out: &mut Vec<Diagnostic>,
    line_index: &LineIndex,
    source: &str,
    file_id: FileId,
    rule_id: &'static str,
    severity: Severity,
    range: TextRange,
    message: String,
    fix: Option<Fix>,
) {
    if is_suppressed(line_index, source, range.start, rule_id) {
        return;
    }
    out.push(Diagnostic {
        rule_id: rule_id.to_string(),
        rule_name: rule_name_for(rule_id),
        severity,
        message,
        file_id,
        range,
        fix,
        type_proof: None,
    });
}

/// Runs all 12 built-in Tier 1 C++ rules (`CPP-001`..`CPP-012`) using `tree-sitter-cpp`.
pub fn analyze_cpp_builtin(file_id: FileId, source: &str) -> Vec<Diagnostic> {
    let grep = Cpp.ast_grep(source);
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    let mut seen_ranges: HashSet<(&'static str, u32, u32)> = HashSet::new();

    for node in grep.root().dfs() {
        let kind = node.kind();
        let r = node.range();
        let tr = TextRange::new(r.start as u32, r.end as u32);

        match kind.as_ref() {
            "call_expression" => {
                let Some(func) = node.field("function") else {
                    continue;
                };
                let func_text = func.text();
                let tail = callee_tail(func_text.as_ref());
                let args = collect_call_args(&node);

                // CPP-001: gets(...)
                if tail == "gets" && args.len() == 1 {
                    if seen_ranges.insert(("CPP-001", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-001",
                            Severity::Error,
                            tr,
                            "Banned `gets()` call performs unbounded buffer writes (CWE-242); use `std::getline` or `std::fgets`."
                                .to_string(),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-002: strcpy / strcat / wcscpy / wcscat
                if matches!(tail, "strcpy" | "strcat" | "wcscpy" | "wcscat") && args.len() == 2 {
                    if seen_ranges.insert(("CPP-002", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-002",
                            Severity::Error,
                            tr,
                            format!(
                                "Unbounded `{tail}()` call risks buffer overflow (CWE-120); prefer `std::string` or bounded copies."
                            ),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-003: sprintf / vsprintf
                if matches!(tail, "sprintf" | "vsprintf") && args.len() >= 2 {
                    if seen_ranges.insert(("CPP-003", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-003",
                            Severity::Error,
                            tr,
                            format!(
                                "Unbounded `{tail}()` call risks buffer overflow (CWE-120); use `std::snprintf` or `std::format`."
                            ),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-004: system(...) / popen(...) / _popen(...)
                if matches!(tail, "system" | "popen" | "_popen") && !args.is_empty() {
                    if seen_ranges.insert(("CPP-004", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-004",
                            Severity::Error,
                            tr,
                            format!(
                                "Shell command invocation `{tail}()` is a command injection sink (CWE-78); prefer `posix_spawn`/`execve` with discrete argv."
                            ),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-005: rand() / srand(...)
                if (tail == "rand" && args.is_empty()) || (tail == "srand" && args.len() == 1) {
                    if seen_ranges.insert(("CPP-005", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-005",
                            Severity::Warning,
                            tr,
                            format!(
                                "Weak PRNG `{tail}()` is predictable (CWE-338); use `<random>` or an OS CSPRNG."
                            ),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-006: EVP_md5() / EVP_sha1() (Safe autofix -> EVP_sha256()) and MD5/SHA1 calls
                if matches!(tail, "EVP_md5" | "EVP_sha1") && args.is_empty() {
                    if seen_ranges.insert(("CPP-006", tr.start.0, tr.end.0)) {
                        let replacement = if func_text.trim().starts_with("::") {
                            "::EVP_sha256()".to_string()
                        } else {
                            "EVP_sha256()".to_string()
                        };
                        let fix = Fix {
                            title: format!("Replace weak `{tail}()` with `EVP_sha256()`"),
                            applicability: Applicability::Safe,
                            edits: vec![Edit {
                                range: tr,
                                replacement,
                            }],
                            required_imports: Vec::new(),
                        };
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-006",
                            Severity::Error,
                            tr,
                            format!(
                                "Weak cryptographic digest `{tail}()` is broken (CWE-327); use `EVP_sha256()`."
                            ),
                            Some(fix),
                        );
                    }
                    continue;
                }
                if matches!(tail, "MD5" | "MD5_Init" | "SHA1" | "SHA1_Init") {
                    if seen_ranges.insert(("CPP-006", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-006",
                            Severity::Error,
                            tr,
                            format!(
                                "Weak cryptographic hash `{tail}()` is broken (CWE-327); migrate to SHA-256 (`EVP_sha256()`)."
                            ),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-008: reinterpret_cast<T>(x)
                if func.kind() == "template_function"
                    && let Some(tname) = func.field("name")
                    && tname.text().as_ref() == "reinterpret_cast"
                {
                    if seen_ranges.insert(("CPP-008", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-008",
                            Severity::Warning,
                            tr,
                            "Unsafe `reinterpret_cast` risks strict-aliasing UB and alignment faults (CWE-704); prefer `std::bit_cast` or `static_cast`."
                                .to_string(),
                            None,
                        );
                    }
                    continue;
                }

                // CPP-009: memcpy/memset/memmove with sizeof(ptr)
                if matches!(tail, "memcpy" | "memset" | "memmove") && args.len() == 3 {
                    let size_arg = &args[2];
                    if size_arg.kind() == "sizeof_expression" {
                        let size_text = size_arg.text();
                        let inner_is_ptr_type = size_text.contains('*')
                            && !size_text.contains("sizeof(*")
                            && !size_text.contains("sizeof( *");
                        let inner_ident = size_arg
                            .dfs()
                            .find(|n| n.kind() == "identifier")
                            .map(|n| n.text().to_string());
                        let is_ptr_var = inner_ident.as_deref().is_some_and(|id| {
                            !size_text.contains(&format!("*{id}"))
                                && enclosing_pointer_vars(&node).contains(id)
                        });
                        if (inner_is_ptr_type || is_ptr_var)
                            && seen_ranges.insert(("CPP-009", tr.start.0, tr.end.0))
                        {
                            push_diag(
                                &mut out,
                                &line_index,
                                source,
                                file_id,
                                "CPP-009",
                                Severity::Error,
                                tr,
                                format!(
                                    "Suspicious `sizeof` on pointer passed to `{tail}()` computes pointer size rather than buffer length (CWE-467)."
                                ),
                                None,
                            );
                        }
                    }
                    continue;
                }

                // CPP-012: non-literal format string in printf / fprintf / snprintf / syslog
                let fmt_idx = match tail {
                    "printf" if !args.is_empty() => Some(0),
                    "fprintf" | "syslog" if args.len() >= 2 => Some(1),
                    "snprintf" if args.len() >= 3 => Some(2),
                    _ => None,
                };
                if let Some(idx) = fmt_idx
                    && let Some(fmt_arg) = args.get(idx)
                    && !is_cpp_string_literal_node(fmt_arg)
                    && seen_ranges.insert(("CPP-012", tr.start.0, tr.end.0))
                {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CPP-012",
                        Severity::Error,
                        tr,
                        format!(
                            "Non-literal format string passed to `{tail}()` enables format-string vulnerability (CWE-134); pass a literal format like `\"%s\"`."
                        ),
                        None,
                    );
                }
            }

            // CPP-007: raw new / delete
            "new_expression" => {
                // Allow placement new: `new (buf) T(...)`
                let is_placement = node.field("placement").is_some();
                if !is_placement && seen_ranges.insert(("CPP-007", tr.start.0, tr.end.0)) {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CPP-007",
                        Severity::Warning,
                        tr,
                        "Raw `new` allocation risks leaks and ownership bugs (CWE-401); prefer `std::make_unique` or `std::make_shared`."
                            .to_string(),
                        None,
                    );
                }
            }
            "delete_expression" => {
                if seen_ranges.insert(("CPP-007", tr.start.0, tr.end.0)) {
                    push_diag(
                        &mut out,
                        &line_index,
                        source,
                        file_id,
                        "CPP-007",
                        Severity::Warning,
                        tr,
                        "Raw `delete` expression indicates manual memory management (CWE-401); prefer RAII smart pointers."
                            .to_string(),
                        None,
                    );
                }
            }

            // CPP-010: empty catch (...) {}
            "catch_clause" => {
                if let Some(body) = node.field("body") {
                    let has_stmt = body
                        .children()
                        .any(|c| c.is_named() && c.kind() != "comment");
                    if !has_stmt && seen_ranges.insert(("CPP-010", tr.start.0, tr.end.0)) {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-010",
                            Severity::Warning,
                            tr,
                            "Empty `catch` block silently swallows exceptions (CWE-390); log, handle, or rethrow."
                                .to_string(),
                            None,
                        );
                    }
                }
            }

            // CPP-011: hardcoded secret/password/API key literal
            "init_declarator" => {
                if let (Some(decl), Some(val)) = (node.field("declarator"), node.field("value"))
                    && is_cpp_string_literal_node(&val)
                {
                    let decl_text = decl.text();
                    let val_text = val.text();
                    if looks_like_secret_name(decl_text.as_ref())
                        && let Some(unquoted) = unquote_cpp_string(val_text.as_ref())
                        && !looks_like_placeholder_secret(&unquoted)
                        && seen_ranges.insert(("CPP-011", tr.start.0, tr.end.0))
                    {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-011",
                            Severity::Error,
                            tr,
                            "Hardcoded secret or credential literal detected (CWE-798); load from environment or secret manager."
                                .to_string(),
                            None,
                        );
                    }
                }
            }
            "assignment_expression" => {
                if let (Some(left), Some(right)) = (node.field("left"), node.field("right"))
                    && is_cpp_string_literal_node(&right)
                {
                    let left_text = left.text();
                    let right_text = right.text();
                    if looks_like_secret_name(left_text.as_ref())
                        && let Some(unquoted) = unquote_cpp_string(right_text.as_ref())
                        && !looks_like_placeholder_secret(&unquoted)
                        && seen_ranges.insert(("CPP-011", tr.start.0, tr.end.0))
                    {
                        push_diag(
                            &mut out,
                            &line_index,
                            source,
                            file_id,
                            "CPP-011",
                            Severity::Error,
                            tr,
                            "Hardcoded secret or credential literal assigned (CWE-798); load from environment or secret manager."
                                .to_string(),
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
    use std::path::PathBuf;
    use std::time::Instant;

    use riffty_core::{
        AnalysisTier, AnalyzePassRequest, Applicability, FileId, Language, LanguageAnalyzerPort,
        WorkspaceFile,
    };

    use super::{CppFastAnalyzer, analyze_cpp_builtin, cpp_fast_rule_catalog};

    fn ids(src: &str) -> Vec<String> {
        analyze_cpp_builtin(FileId(1), src)
            .into_iter()
            .map(|d| d.rule_id)
            .collect()
    }

    #[test]
    fn catalog_has_all_twelve_rules() {
        let cat = cpp_fast_rule_catalog();
        assert_eq!(cat.len(), 12);
        for (i, doc) in cat.iter().enumerate() {
            assert_eq!(doc.id, format!("CPP-{:03}", i + 1));
            assert_eq!(doc.language, Language::Cpp);
            assert!(!doc.summary.is_empty());
        }
    }

    #[test]
    fn cpp_001_gets_detected() {
        let src = "void f() { char buf[64]; gets(buf); }\n";
        assert_eq!(ids(src), vec!["CPP-001"]);
    }

    #[test]
    fn cpp_002_strcpy_strcat_detected() {
        let src = "void f(char* d, const char* s) { std::strcpy(d, s); strcat(d, s); }\n";
        assert_eq!(ids(src), vec!["CPP-002", "CPP-002"]);
    }

    #[test]
    fn cpp_003_sprintf_detected() {
        let src = "void f(char* b, const char* s) { sprintf(b, \"%s\", s); }\n";
        assert_eq!(ids(src), vec!["CPP-003"]);
    }

    #[test]
    fn cpp_004_system_popen_detected() {
        let src = "void f(const char* c) { std::system(c); popen(c, \"r\"); }\n";
        assert_eq!(ids(src), vec!["CPP-004", "CPP-004"]);
    }

    #[test]
    fn cpp_005_rand_srand_detected() {
        let src = "int f() { srand(1); return std::rand(); }\n";
        assert_eq!(ids(src), vec!["CPP-005", "CPP-005"]);
    }

    #[test]
    fn cpp_006_weak_hash_with_safe_autofix() {
        let src = "const void* f() { return EVP_md5(); }\n";
        let diags = analyze_cpp_builtin(FileId(1), src);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].rule_id, "CPP-006");
        let fix = diags[0].fix.as_ref().expect("expected safe fix");
        assert_eq!(fix.applicability, Applicability::Safe);
        assert_eq!(fix.edits[0].replacement, "EVP_sha256()");
        assert_eq!(fix.edits[0].range.slice(src), Some("EVP_md5()"));
    }

    #[test]
    fn cpp_007_raw_new_delete_detected_and_placement_new_allowed() {
        let src = r#"
void f(void* arena) {
    int* p = new int(42);
    delete p;
    int* q = new (arena) int(7);
}
"#;
        assert_eq!(ids(src), vec!["CPP-007", "CPP-007"]);
    }

    #[test]
    fn cpp_008_reinterpret_cast_detected() {
        let src = "float f(int* p) { return *reinterpret_cast<float*>(p); }\n";
        assert_eq!(ids(src), vec!["CPP-008"]);
    }

    #[test]
    fn cpp_009_memcpy_memset_sizeof_ptr_detected() {
        let src = r#"
void wipe(char* buf, const char* src) {
    std::memset(buf, 0, sizeof(buf));
    memcpy(buf, src, sizeof(char*));
}
void safe_wipe(char* buf) {
    std::memset(buf, 0, sizeof(*buf));
}
"#;
        assert_eq!(ids(src), vec!["CPP-009", "CPP-009"]);
    }

    #[test]
    fn cpp_010_empty_catch_detected() {
        let src = r#"
void f() {
    try { work(); } catch (...) {}
    try { work(); } catch (const int&) { handle(); }
}
"#;
        assert_eq!(ids(src), vec!["CPP-010"]);
    }

    #[test]
    fn cpp_011_hardcoded_secret_detected_and_placeholder_ignored() {
        let src = r#"
void f() {
    const char* api_key = "sk_live_1234567890abcdef";
    const char* password = "changeme_example";
}
"#;
        assert_eq!(ids(src), vec!["CPP-011"]);
    }

    #[test]
    fn cpp_012_non_literal_printf_detected_and_literal_allowed() {
        let src = r#"
void f(const char* user) {
    printf(user);
    printf("%s\n", user);
}
"#;
        assert_eq!(ids(src), vec!["CPP-012"]);
    }

    #[test]
    fn suppression_comment_and_comments_ignored() {
        let src = r#"
void f(char* b, const char* s) {
    // gets(b); strcpy(b, s);
    // riffty:ignore[CPP-001]
    gets(b);
    const char* doc = "EVP_md5() system(\"ls\")";
    (void)doc;
}
"#;
        assert!(ids(src).is_empty());
    }

    #[test]
    fn analyzer_port_is_deterministic_and_under_50ms() {
        let analyzer = CppFastAnalyzer::default();
        let src = r#"
#include <cstdio>
#include <cstring>
void f(char* buf, const char* user) {
    strcpy(buf, user);
    const void* md = EVP_sha1();
    printf(user);
}
"#;
        let wf = WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("src/app.cpp"),
            relative_path: "src/app.cpp".to_string(),
            source: src.to_string(),
        };
        let files = vec![wf];
        let root = PathBuf::from(".");
        let req = AnalyzePassRequest {
            workspace_root: root.as_path(),
            files: &files,
            rules_paths: &[],
            allow_unsafe: false,
            pass_index: 0,
            scoped_ranges: None,
        };
        let t0 = Instant::now();
        let resp1 = analyzer.analyze_pass(&req).expect("pass 1");
        let elapsed_ms = t0.elapsed().as_millis();
        let resp2 = analyzer.analyze_pass(&req).expect("pass 2");
        assert_eq!(resp1.diagnostics, resp2.diagnostics);
        assert_eq!(resp1.provenance.language, Language::Cpp);
        assert_eq!(resp1.provenance.tier, AnalysisTier::Tier1Syntactic);
        assert_eq!(resp1.diagnostics.len(), 3);
        assert!(elapsed_ms < 50, "expected < 50ms, took {elapsed_ms}ms");
    }

    #[test]
    fn evaluates_custom_cpp_refaster_yaml_rules() {
        let yaml = r#"
rules:
  - id: CPP-CUSTOM-001
    language: cpp
    name: replace-atoi-with-stoi
    severity: warning
    applicability: safe
    message: "Prefer std::stoi over atoi for error checking."
    pattern: 'atoi($X)'
    replace: 'std::stoi($X)'
"#;
        let rules = riffty_adapter_refaster::RefasterYamlRule::cpp_rules_from_str(yaml)
            .expect("parse cpp yaml");
        let analyzer = CppFastAnalyzer::with_refaster_rules(rules);
        let wf = WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("src/parse.cpp"),
            relative_path: "src/parse.cpp".to_string(),
            source: "int parse(const char* s) { return atoi(s); }\n".to_string(),
        };
        let files = vec![wf];
        let root = PathBuf::from(".");
        let req = AnalyzePassRequest {
            workspace_root: root.as_path(),
            files: &files,
            rules_paths: &[],
            allow_unsafe: false,
            pass_index: 0,
            scoped_ranges: None,
        };
        let resp = analyzer.analyze_pass(&req).expect("analyze");
        assert_eq!(resp.diagnostics.len(), 1);
        assert_eq!(resp.diagnostics[0].rule_id, "CPP-CUSTOM-001");
        let fix = resp.diagnostics[0].fix.as_ref().expect("expected fix");
        assert_eq!(fix.edits[0].replacement, "std::stoi(s)");
    }
}
