use ast_grep_language::{LanguageExt, Zig};
use riffty_adapter_refaster::{RefasterYamlRule, evaluate_zig_refaster_rules};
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

/// Documentation metadata for all built-in Tier 1 Zig rules (used by `riffty explain` and SARIF).
pub fn zig_fast_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "ZIG-001",
            name: "zig-sec-runtime-safety-disabled",
            language: Language::Zig,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Never disable Zig runtime safety checks with `@setRuntimeSafety(false)` in production code (CWE-119).",
            rationale: "Disabling runtime safety turns bounds, overflow, null-unwrap, and alignment checks into Undefined Behavior even in Debug and ReleaseSafe builds.",
            bad_example: "fn parse(buf: []const u8) u8 {\n    @setRuntimeSafety(false);\n    return buf[0];\n}",
            good_example: "fn parse(buf: []const u8) u8 {\n    @setRuntimeSafety(true);\n    return buf[0];\n}",
            reference_url: Some("https://cwe.mitre.org/data/definitions/119.html"),
        },
        RuleDoc {
            id: "ZIG-002",
            name: "zig-rel-unreachable-in-production",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid bare `unreachable` in non-test code; reaching it in ReleaseFast/ReleaseSmall causes Undefined Behavior.",
            rationale: "In optimized release builds, `unreachable` is an optimizer assumption rather than a trap. Return an explicit error or handle all cases exhaustively.",
            bad_example: "fn decode(tag: u8) u32 {\n    if (tag == 0) return 1;\n    unreachable;\n}",
            good_example: "fn decode(tag: u8) !u32 {\n    if (tag == 0) return 1;\n    return error.InvalidTag;\n}",
            reference_url: Some("https://ziglang.org/documentation/master/#unreachable"),
        },
        RuleDoc {
            id: "ZIG-003",
            name: "zig-sec-unchecked-ptr-align-cast",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Audit `@ptrCast` and `@alignCast` unchecked pointer casts (CWE-704).",
            rationale: "Incorrect pointer type or alignment casts violate memory safety and cause Undefined Behavior on misaligned or aliased reads/writes. Prefer `std.mem.bytesAsValue` or safe slice APIs.",
            bad_example: "const p: *u64 = @ptrCast(@alignCast(raw_ptr));",
            good_example: "const val = std.mem.readInt(u64, bytes[0..8], .little);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/704.html"),
        },
        RuleDoc {
            id: "ZIG-004",
            name: "zig-rel-catch-unreachable",
            language: Language::Zig,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Never use `catch unreachable` on fallible expressions in production code (CWE-755).",
            rationale: "If the error union returns an error at runtime, `catch unreachable` triggers Undefined Behavior in ReleaseFast/ReleaseSmall. Propagate with `try` or handle the error explicitly.",
            bad_example: "const n = parseCount(input) catch unreachable;",
            good_example: "const n = try parseCount(input);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/755.html"),
        },
        RuleDoc {
            id: "ZIG-005",
            name: "zig-sec-weak-hash-md5-sha1",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "Safe",
            summary: "Avoid weak cryptographic hash algorithms `std.crypto.hash.Md5` and `std.crypto.hash.Sha1` (CWE-327).",
            rationale: "MD5 and SHA-1 are cryptographically broken and vulnerable to practical collision attacks. Use `std.crypto.hash.sha2.Sha256` or `std.crypto.hash.Blake3`.",
            bad_example: "const Hash = std.crypto.hash.Md5;",
            good_example: "const Hash = std.crypto.hash.sha2.Sha256;",
            reference_url: Some("https://cwe.mitre.org/data/definitions/327.html"),
        },
        RuleDoc {
            id: "ZIG-006",
            name: "zig-sec-unsafe-c-interop",
            language: Language::Zig,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Avoid unsafe C stdlib calls (`std.c.system`, `std.c.strcpy`, `std.c.strcat`, `std.c.sprintf`, `std.c.gets`) (CWE-78/CWE-120).",
            rationale: "Unbounded C string functions cause buffer overflows and `system()` invokes a shell susceptible to command injection. Use `std.process.Child` and Zig slice-bounded APIs.",
            bad_example: "_ = std.c.system(cmd_ptr);",
            good_example: "var child = std.process.Child.init(&.{ \"ls\", \"-la\" }, allocator);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/78.html"),
        },
        RuleDoc {
            id: "ZIG-007",
            name: "zig-sec-hardcoded-secret",
            language: Language::Zig,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Do not hardcode secrets, API keys, tokens, or passwords in Zig source literals (CWE-798).",
            rationale: "Hardcoded credentials are extracted trivially from binaries and source history. Load secrets from environment variables or a secret manager at runtime.",
            bad_example: "const api_key = \"sk_live_994812039481203948\";",
            good_example: "const api_key = try std.process.getEnvVarOwned(allocator, \"API_KEY\");",
            reference_url: Some("https://cwe.mitre.org/data/definitions/798.html"),
        },
        RuleDoc {
            id: "ZIG-008",
            name: "zig-sec-non-crypto-prng",
            language: Language::Zig,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Do not use `std.rand.DefaultPrng` or `std.Random.DefaultPrng` in security contexts (CWE-338).",
            rationale: "DefaultPrng (Xoshiro256++) is a non-cryptographic PRNG whose state can be recovered from outputs. Use `std.crypto.random` for tokens, keys, nonces, and salts.",
            bad_example: "fn generateToken(seed: u64) u64 {\n    var prng = std.Random.DefaultPrng.init(seed);\n    return prng.random().int(u64);\n}",
            good_example: "fn generateToken() u64 {\n    return std.crypto.random.int(u64);\n}",
            reference_url: Some("https://cwe.mitre.org/data/definitions/338.html"),
        },
        RuleDoc {
            id: "ZIG-009",
            name: "zig-rel-ignored-error-empty-catch",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid empty `catch {}` blocks that silently swallow errors (CWE-391).",
            rationale: "Silently discarding errors hides I/O, allocation, and authorization failures. Propagate with `try` or log/handle the captured error (`catch |err| { ... }`).",
            bad_example: "writer.flush() catch {};",
            good_example: "writer.flush() catch |err| return err;",
            reference_url: Some("https://cwe.mitre.org/data/definitions/391.html"),
        },
        RuleDoc {
            id: "ZIG-010",
            name: "zig-sec-uninitialized-security-buffer",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid leaving security-sensitive buffers (`key`, `token`, `nonce`, `secret`, `password`) `undefined` or zero-initialized via `std.mem.zeroes` (CWE-457).",
            rationale: "Reading an `undefined` buffer exposes stale stack memory (Undefined Behavior), and all-zero keys/nonces break cryptographic assumptions. Fill buffers via `std.crypto.random.bytes`.",
            bad_example: "var secret_key: [32]u8 = undefined;",
            good_example: "var secret_key: [32]u8 = undefined;\nstd.crypto.random.bytes(&secret_key);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/457.html"),
        },
        RuleDoc {
            id: "ZIG-011",
            name: "zig-rel-debug-print-in-production",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `std.debug.print` in production code; use structured `std.log` instead.",
            rationale: "`std.debug.print` acquires a global stderr mutex, ignores log-level filtering, and can leak sensitive diagnostics in production builds.",
            bad_example: "std.debug.print(\"user={s}\\n\", .{user});",
            good_example: "std.log.info(\"user={s}\", .{user});",
            reference_url: Some("https://ziglang.org/documentation/master/std/#std.log"),
        },
        RuleDoc {
            id: "ZIG-012",
            name: "zig-perf-page-allocator-in-loop",
            language: Language::Zig,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Avoid `std.heap.page_allocator` inside `while`/`for` loops.",
            rationale: "`std.heap.page_allocator` issues an OS `mmap`/`VirtualAlloc` syscall per allocation and rounds up to full memory pages (4KB–16KB). Pass an `ArenaAllocator` or `GeneralPurposeAllocator` instead.",
            bad_example: "for (items) |item| {\n    const buf = try std.heap.page_allocator.alloc(u8, item.len);\n    defer std.heap.page_allocator.free(buf);\n}",
            good_example: "var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);\ndefer arena.deinit();\nconst alloc = arena.allocator();",
            reference_url: Some("https://ziglang.org/documentation/master/std/#std.heap.page_allocator"),
        },
    ]
}

#[derive(Default)]
pub struct ZigFastAnalyzer {
    pub refaster_rules: Vec<RefasterYamlRule>,
}

impl ZigFastAnalyzer {
    pub fn with_refaster_rules(refaster_rules: Vec<RefasterYamlRule>) -> Self {
        Self { refaster_rules }
    }
}

impl LanguageAnalyzerPort for ZigFastAnalyzer {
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

            let mut file_diags = Vec::new();
            if !is_zig_test_path(&wf.relative_path) && !wf.relative_path.ends_with(".zon") {
                file_diags.extend(analyze_zig_builtin(wf.file_id, &wf.source));
            }
            if !self.refaster_rules.is_empty() {
                file_diags.extend(evaluate_zig_refaster_rules(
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
                language: Language::Zig,
                tier: AnalysisTier::Tier1Syntactic,
                files_analyzed,
                runtime_detail: Some(format!(
                    "tree-sitter-zig (in-process, 12 built-in rules + {} custom YAML rule(s))",
                    self.refaster_rules.len()
                )),
                degraded_reason: None,
                remediation_hint: Some(
                    "Zig currently runs at Tier 1 (tree-sitter-zig); Tier 2 semantic analysis (riffty-zig-runner via zig ast-check) is available when configured."
                        .to_string(),
                ),
            },
        })
    }
}

pub fn is_zig_test_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    norm.ends_with("_test.zig")
        || norm.ends_with(".test.zig")
        || norm.contains("/testdata/")
        || norm.starts_with("testdata/")
        || norm.contains("/.zig-cache/")
        || norm.starts_with(".zig-cache/")
        || norm.contains("/zig-out/")
        || norm.starts_with("zig-out/")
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

fn is_in_test_decl<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    node.ancestors().any(|a| a.kind() == "test_declaration")
}

fn is_in_loop<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> bool {
    for anc in node.ancestors() {
        let k = anc.kind();
        if matches!(k.as_ref(), "while_statement" | "while_expression" | "for_statement" | "for_expression") {
            return true;
        }
        if matches!(k.as_ref(), "function_declaration" | "test_declaration") {
            return false;
        }
    }
    false
}

fn enclosing_fn_name<D: ast_grep_core::Doc>(node: &ast_grep_core::Node<'_, D>) -> Option<String> {
    for anc in node.ancestors() {
        if anc.kind() == "function_declaration" {
            for child in anc.children() {
                if child.kind() == "identifier" {
                    return Some(child.text().to_string());
                }
            }
        }
    }
    None
}

fn has_secret_keyword(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret", "token", "api_key", "apikey", "password", "passwd", "private_key", "priv_key",
        "auth_key", "signing_key", "jwt", "bearer", "nonce", "salt", "csrf", "session", "otp",
        "hmac", "encrypt", "decrypt", "cipher",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn has_security_buffer_keyword(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "secret", "key", "token", "nonce", "salt", "password", "passwd", "iv", "seed", "digest",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn is_placeholder_secret(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.is_empty()
        || val.len() < 8
        || [
            "changeme",
            "placeholder",
            "example",
            "your_",
            "your-",
            "dummy",
            "test_",
            "xxxx",
            "00000000",
            "replace_me",
            "<",
            "${",
        ]
        .iter()
        .any(|p| lower.contains(p))
}

fn unquote_zig_string(s: &str) -> Option<&str> {
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

fn compact_ws(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Core deterministic Tier 1 Zig analyzer implementing rules `ZIG-001` through `ZIG-012`.
pub fn analyze_zig_builtin(file_id: FileId, source: &str) -> Vec<Diagnostic> {
    let grep = Zig.ast_grep(source);
    let root = grep.root();
    let line_index = LineIndex::new(source);
    let mut out = Vec::new();
    let mut emitted_spans: Vec<(usize, usize, &'static str)> = Vec::new();

    let mut push_diag = |rule_id: &'static str, diag: Diagnostic| {
        let key = (diag.range.start.0 as usize, diag.range.end.0 as usize, rule_id);
        if !emitted_spans.contains(&key) {
            emitted_spans.push(key);
            out.push(diag);
        }
    };

    for node in root.dfs() {
        let kind = node.kind();
        let in_test = is_in_test_decl(&node);

        // ZIG-001: @setRuntimeSafety(false) -> Safe autofix to @setRuntimeSafety(true)
        // ZIG-003: @ptrCast(...) / @alignCast(...)
        if kind == "builtin_function" {
            let text = node.text();
            let compact = compact_ws(&text);
            if compact == "@setRuntimeSafety(false)" {
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-001") {
                    // Find exact `false` token inside the builtin_function for minimal edit
                    let (edit_range, replacement) = if let Some(false_node) = node
                        .dfs()
                        .find(|n| n.text().trim() == "false" && n.range().start > r.start)
                    {
                        let fr = false_node.range();
                        (TextRange::new(fr.start as u32, fr.end as u32), "true".to_string())
                    } else {
                        (range, "@setRuntimeSafety(true)".to_string())
                    };
                    push_diag(
                        "ZIG-001",
                        Diagnostic {
                            rule_id: "ZIG-001".to_string(),
                            rule_name: "zig-sec-runtime-safety-disabled".to_string(),
                            severity: Severity::Error,
                            file_id,
                            range,
                            message: "Runtime safety checks are disabled (`@setRuntimeSafety(false)`, CWE-119). Re-enable runtime safety.".to_string(),
                            type_proof: None,
                            fix: Some(Fix {
                                title: "Enable Zig runtime safety".to_string(),
                                applicability: Applicability::Safe,
                                edits: vec![Edit {
                                    range: edit_range,
                                    replacement,
                                }],
                                required_imports: Vec::new(),
                            }),
                        },
                    );
                }
            } else if text.starts_with("@ptrCast(") || text.starts_with("@alignCast(") {
                let builtin_name = if text.starts_with("@ptrCast") {
                    "@ptrCast"
                } else {
                    "@alignCast"
                };
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-003") {
                    push_diag(
                        "ZIG-003",
                        Diagnostic {
                            rule_id: "ZIG-003".to_string(),
                            rule_name: "zig-sec-unchecked-ptr-align-cast".to_string(),
                            severity: Severity::Warning,
                            file_id,
                            range,
                            message: format!(
                                "Unchecked pointer cast `{builtin_name}` can violate type/alignment safety (CWE-704); prefer safe slice/memory helpers or justify with `// riffty:ignore[ZIG-003]`."
                            ),
                            type_proof: None,
                            fix: None,
                        },
                    );
                }
            }
        }

        // ZIG-004: `catch unreachable`
        // ZIG-009: `catch {}`
        if kind == "binary_expression" || kind == "catch_expression" {
            let mut saw_catch = false;
            let mut rhs_node = None;
            for child in node.children() {
                if child.text() == "catch" {
                    saw_catch = true;
                    continue;
                }
                if saw_catch && child.kind() != "comment" {
                    rhs_node = Some(child);
                }
            }
            if let Some(rhs_node) = rhs_node {
                let rhs_trimmed = rhs_node.text();
                let rhs_compact = compact_ws(&rhs_trimmed);
                if rhs_compact == "unreachable" && !in_test {
                    let r = node.range();
                    let range = TextRange::new(r.start as u32, r.end as u32);
                    if !is_suppressed(&line_index, source, range.start, "ZIG-004") {
                        push_diag(
                            "ZIG-004",
                            Diagnostic {
                                rule_id: "ZIG-004".to_string(),
                                rule_name: "zig-rel-catch-unreachable".to_string(),
                                severity: Severity::Error,
                                file_id,
                                range,
                                message: "`catch unreachable` causes Undefined Behavior in ReleaseFast/ReleaseSmall if an error occurs (CWE-755); propagate with `try` or handle explicitly.".to_string(),
                                type_proof: None,
                                fix: None,
                            },
                        );
                    }
                } else if rhs_compact == "{}" {
                    let r = node.range();
                    let range = TextRange::new(r.start as u32, r.end as u32);
                    if !is_suppressed(&line_index, source, range.start, "ZIG-009") {
                        push_diag(
                            "ZIG-009",
                            Diagnostic {
                                rule_id: "ZIG-009".to_string(),
                                rule_name: "zig-rel-ignored-error-empty-catch".to_string(),
                                severity: Severity::Warning,
                                file_id,
                                range,
                                message: "Empty `catch {}` silently swallows errors (CWE-391); propagate with `try` or handle the error explicitly.".to_string(),
                                type_proof: None,
                                fix: None,
                            },
                        );
                    }
                }
            }
        }

        // ZIG-002: bare `unreachable` in non-test code (excluding `catch unreachable` which is ZIG-004)
        if !in_test
            && (kind == "unreachable" || kind == "unreachable_expression")
            && node.text().trim() == "unreachable"
        {
            let is_catch_rhs = node.parent().is_some_and(|p| {
                (p.kind() == "binary_expression" || p.kind() == "catch_expression")
                    && p.children().any(|c| c.text() == "catch")
            });
            if !is_catch_rhs {
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-002") {
                    push_diag(
                        "ZIG-002",
                        Diagnostic {
                            rule_id: "ZIG-002".to_string(),
                            rule_name: "zig-rel-unreachable-in-production".to_string(),
                            severity: Severity::Warning,
                            file_id,
                            range,
                            message: "Bare `unreachable` in non-test code triggers Undefined Behavior in ReleaseFast/ReleaseSmall if reached; return an error instead.".to_string(),
                            type_proof: None,
                            fix: None,
                        },
                    );
                }
            }
        }

        // Field expressions: ZIG-005 (weak hash), ZIG-006 (unsafe C interop), ZIG-008 (DefaultPrng),
        // ZIG-011 (std.debug.print), ZIG-012 (std.heap.page_allocator in loop)
        if kind == "field_expression" {
            let text = node.text();
            let trimmed = text.trim();

            // ZIG-005: std.crypto.hash.Md5 or std.crypto.hash.Sha1 -> Safe autofix to std.crypto.hash.sha2.Sha256
            if trimmed == "std.crypto.hash.Md5" || trimmed == "std.crypto.hash.Sha1" {
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-005") {
                    push_diag(
                        "ZIG-005",
                        Diagnostic {
                            rule_id: "ZIG-005".to_string(),
                            rule_name: "zig-sec-weak-hash-md5-sha1".to_string(),
                            severity: Severity::Warning,
                            file_id,
                            range,
                            message: format!(
                                "Weak cryptographic hash `{trimmed}` is broken (CWE-327); use `std.crypto.hash.sha2.Sha256`."
                            ),
                            type_proof: None,
                            fix: Some(Fix {
                                title: "Replace weak hash with std.crypto.hash.sha2.Sha256".to_string(),
                                applicability: Applicability::Safe,
                                edits: vec![Edit {
                                    range,
                                    replacement: "std.crypto.hash.sha2.Sha256".to_string(),
                                }],
                                required_imports: Vec::new(),
                            }),
                        },
                    );
                }
            }

            // ZIG-006: unsafe C interop functions
            if matches!(
                trimmed,
                "std.c.system"
                    | "std.c.strcpy"
                    | "std.c.strcat"
                    | "std.c.sprintf"
                    | "std.c.gets"
            ) {
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-006") {
                    push_diag(
                        "ZIG-006",
                        Diagnostic {
                            rule_id: "ZIG-006".to_string(),
                            rule_name: "zig-sec-unsafe-c-interop".to_string(),
                            severity: Severity::Error,
                            file_id,
                            range,
                            message: format!(
                                "Unsafe C interop call `{trimmed}` risks command injection or buffer overflow (CWE-78/CWE-120); use safe Zig stdlib APIs."
                            ),
                            type_proof: None,
                            fix: None,
                        },
                    );
                }
            }

            // ZIG-008: std.rand.DefaultPrng / std.Random.DefaultPrng in security context
            if trimmed == "std.rand.DefaultPrng" || trimmed == "std.Random.DefaultPrng" {
                let fn_is_sec = enclosing_fn_name(&node).is_some_and(|n| has_secret_keyword(&n));
                let decl_is_sec = node.ancestors().any(|a| {
                    a.kind() == "variable_declaration"
                        && a.children()
                            .find(|c| c.kind() == "identifier")
                            .is_some_and(|id| has_secret_keyword(&id.text()))
                });
                if fn_is_sec || decl_is_sec {
                    let r = node.range();
                    let range = TextRange::new(r.start as u32, r.end as u32);
                    if !is_suppressed(&line_index, source, range.start, "ZIG-008") {
                        push_diag(
                            "ZIG-008",
                            Diagnostic {
                                rule_id: "ZIG-008".to_string(),
                                rule_name: "zig-sec-non-crypto-prng".to_string(),
                                severity: Severity::Error,
                                file_id,
                                range,
                                message: format!(
                                    "Non-cryptographic PRNG `{trimmed}` used in security context (CWE-338); use `std.crypto.random`."
                                ),
                                type_proof: None,
                                fix: None,
                            },
                        );
                    }
                }
            }

            // ZIG-011: std.debug.print in production (non-test) code
            if !in_test && trimmed == "std.debug.print" {
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-011") {
                    push_diag(
                        "ZIG-011",
                        Diagnostic {
                            rule_id: "ZIG-011".to_string(),
                            rule_name: "zig-rel-debug-print-in-production".to_string(),
                            severity: Severity::Warning,
                            file_id,
                            range,
                            message: "`std.debug.print` in production code locks global stderr and bypasses log levels; use `std.log`.".to_string(),
                            type_proof: None,
                            fix: None,
                        },
                    );
                }
            }

            // ZIG-012: std.heap.page_allocator inside a loop
            if trimmed == "std.heap.page_allocator" && is_in_loop(&node) {
                let r = node.range();
                let range = TextRange::new(r.start as u32, r.end as u32);
                if !is_suppressed(&line_index, source, range.start, "ZIG-012") {
                    push_diag(
                        "ZIG-012",
                        Diagnostic {
                            rule_id: "ZIG-012".to_string(),
                            rule_name: "zig-perf-page-allocator-in-loop".to_string(),
                            severity: Severity::Warning,
                            file_id,
                            range,
                            message: "`std.heap.page_allocator` inside a loop issues OS page-allocation syscalls per iteration; hoist an `ArenaAllocator` or `GeneralPurposeAllocator` outside the loop.".to_string(),
                            type_proof: None,
                            fix: None,
                        },
                    );
                }
            }
        }

        // Variable declarations: ZIG-007 (hardcoded secret) and ZIG-010 (uninitialized security buffer)
        if kind == "variable_declaration" && !in_test {
            let var_name = node
                .children()
                .find(|c| c.kind() == "identifier")
                .map(|c| c.text().to_string());

            if let Some(name) = var_name {
                // Find the initializer expression (the first token/node after `=` that is not `;` or comment)
                let mut saw_eq = false;
                let mut init_node = None;
                for child in node.children() {
                    if child.text() == "=" {
                        saw_eq = true;
                        continue;
                    }
                    if saw_eq && child.text() != ";" && child.kind() != "comment" {
                        init_node = Some(child);
                        break;
                    }
                }

                if let Some(init) = init_node {
                    let init_text = init.text();
                    let init_trimmed = init_text.trim();

                    // ZIG-007: hardcoded secret/API key string literal
                    if has_secret_keyword(&name)
                        && let Some(unquoted) = unquote_zig_string(init_trimmed)
                        && !is_placeholder_secret(unquoted)
                    {
                        let r = node.range();
                        let range = TextRange::new(r.start as u32, r.end as u32);
                        if !is_suppressed(&line_index, source, range.start, "ZIG-007") {
                            push_diag(
                                "ZIG-007",
                                Diagnostic {
                                    rule_id: "ZIG-007".to_string(),
                                    rule_name: "zig-sec-hardcoded-secret".to_string(),
                                    severity: Severity::Error,
                                    file_id,
                                    range,
                                    message: format!(
                                        "Hardcoded secret literal assigned to `{name}` (CWE-798); load secrets from environment or a secret store."
                                    ),
                                    type_proof: None,
                                    fix: None,
                                },
                            );
                        }
                    }

                    // ZIG-010: uninitialized (`undefined`) or zeroed (`std.mem.zeroes`) security buffer
                    if has_security_buffer_keyword(&name)
                        && (init_trimmed == "undefined"
                            || init_trimmed.starts_with("std.mem.zeroes("))
                    {
                        // If the enclosing block immediately fills this buffer with std.crypto.random.bytes(&name), skip
                        let filled_by_crypto = node.parent().is_some_and(|blk| {
                            let bt = blk.text();
                            bt.contains(&format!("std.crypto.random.bytes(&{name})"))
                                || bt.contains(&format!("std.crypto.random.bytes({name})"))
                        });
                        if !filled_by_crypto {
                            let r = node.range();
                            let range = TextRange::new(r.start as u32, r.end as u32);
                            if !is_suppressed(&line_index, source, range.start, "ZIG-010") {
                                push_diag(
                                    "ZIG-010",
                                    Diagnostic {
                                        rule_id: "ZIG-010".to_string(),
                                        rule_name: "zig-sec-uninitialized-security-buffer"
                                            .to_string(),
                                        severity: Severity::Warning,
                                        file_id,
                                        range,
                                        message: format!(
                                            "Security buffer `{name}` initialized with `{init_trimmed}` (CWE-457); populate explicitly via `std.crypto.random.bytes(&{name})`."
                                        ),
                                        type_proof: None,
                                        fix: None,
                                    },
                                );
                            }
                        }
                    }
                }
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
    use std::path::Path;

    use riffty_core::{
        AnalyzePassRequest, Applicability, FileId, Language, LanguageAnalyzerPort, WorkspaceFile,
    };

    use super::{ZigFastAnalyzer, analyze_zig_builtin, zig_fast_rule_catalog};

    fn apply_single_edit(src: &str, diag: &riffty_core::Diagnostic) -> String {
        let fix = diag.fix.as_ref().expect("expected fix");
        assert_eq!(fix.edits.len(), 1);
        let e = &fix.edits[0];
        let mut out = String::new();
        out.push_str(&src[..e.range.start.0 as usize]);
        out.push_str(&e.replacement);
        out.push_str(&src[e.range.end.0 as usize..]);
        out
    }

    #[test]
    fn catalog_has_all_12_zig_rules() {
        let cat = zig_fast_rule_catalog();
        assert_eq!(cat.len(), 12);
        for (idx, doc) in cat.iter().enumerate() {
            assert_eq!(doc.id, format!("ZIG-{:03}", idx + 1));
            assert_eq!(doc.language, Language::Zig);
            assert!(!doc.summary.is_empty());
            assert!(!doc.rationale.is_empty());
        }
    }

    #[test]
    fn zig_001_runtime_safety_disabled_with_safe_autofix() {
        let src = r#"
pub fn parse(buf: []const u8) u8 {
    @setRuntimeSafety(false);
    return buf[0];
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z1: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-001").collect();
        assert_eq!(z1.len(), 1, "expected ZIG-001, got {diags:?}");
        assert_eq!(z1[0].fix.as_ref().unwrap().applicability, Applicability::Safe);
        let fixed = apply_single_edit(src, z1[0]);
        assert!(fixed.contains("@setRuntimeSafety(true);"));
        assert!(analyze_zig_builtin(FileId(1), &fixed).is_empty());
    }

    #[test]
    fn zig_002_unreachable_in_production_skips_test_block() {
        let src = r#"
pub fn decode(tag: u8) u32 {
    if (tag == 0) return 1;
    unreachable;
}

test "allowed in test" {
    if (false) unreachable;
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z2: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-002").collect();
        assert_eq!(z2.len(), 1, "expected exactly 1 ZIG-002 outside test, got {diags:?}");
    }

    #[test]
    fn zig_003_unchecked_ptr_and_align_cast() {
        let src = r#"
pub fn castIt(raw: *anyopaque) *u64 {
    return @ptrCast(@alignCast(raw));
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z3: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-003").collect();
        assert_eq!(z3.len(), 2, "expected 2 ZIG-003 findings, got {diags:?}");
    }

    #[test]
    fn zig_004_catch_unreachable_not_double_reported_as_zig_002() {
        let src = r#"
pub fn run() u32 {
    return parse() catch unreachable;
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z4: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-004").collect();
        let z2: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-002").collect();
        assert_eq!(z4.len(), 1, "expected 1 ZIG-004, got {diags:?}");
        assert_eq!(z2.len(), 0, "catch unreachable must not double-report ZIG-002");
    }

    #[test]
    fn zig_005_weak_hash_md5_sha1_with_safe_autofix() {
        let src = r#"
const std = @import("std");
pub const WeakMd5 = std.crypto.hash.Md5;
pub const WeakSha1 = std.crypto.hash.Sha1;
pub const Strong = std.crypto.hash.sha2.Sha256;
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z5: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-005").collect();
        assert_eq!(z5.len(), 2, "expected 2 ZIG-005 findings, got {diags:?}");
        assert_eq!(z5[0].fix.as_ref().unwrap().applicability, Applicability::Safe);
        let fixed_first = apply_single_edit(src, z5[0]);
        assert!(fixed_first.contains("pub const WeakMd5 = std.crypto.hash.sha2.Sha256;"));
    }

    #[test]
    fn zig_006_unsafe_c_interop() {
        let src = r#"
const std = @import("std");
pub fn danger(cmd: [*:0]const u8) void {
    _ = std.c.system(cmd);
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        assert!(diags.iter().any(|d| d.rule_id == "ZIG-006"), "got {diags:?}");
    }

    #[test]
    fn zig_007_hardcoded_secret_ignores_placeholder() {
        let src = r#"
const api_key = "sk_live_994812039481203948";
const dummy_token = "placeholder_value";
const label = "hello_world_normal_string";
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z7: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-007").collect();
        assert_eq!(z7.len(), 1, "expected 1 ZIG-007, got {diags:?}");
    }

    #[test]
    fn zig_008_default_prng_in_security_context_only() {
        let src = r#"
const std = @import("std");
pub fn generateToken(seed: u64) u64 {
    var prng = std.Random.DefaultPrng.init(seed);
    return prng.random().int(u64);
}
pub fn shuffleCards(seed: u64) u64 {
    var prng = std.Random.DefaultPrng.init(seed);
    return prng.random().int(u64);
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z8: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-008").collect();
        assert_eq!(z8.len(), 1, "expected 1 ZIG-008 in security context, got {diags:?}");
    }

    #[test]
    fn zig_009_empty_catch_block() {
        let src = r#"
pub fn flushIt(w: anytype) void {
    w.flush() catch {};
    w.flush() catch |err| {
        _ = err;
    };
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z9: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-009").collect();
        assert_eq!(z9.len(), 1, "expected 1 ZIG-009, got {diags:?}");
    }

    #[test]
    fn zig_010_uninitialized_security_buffer() {
        let src = r#"
const std = @import("std");
pub fn badKey() [32]u8 {
    var secret_key: [32]u8 = undefined;
    return secret_key;
}
pub fn goodKey() [32]u8 {
    var secret_key: [32]u8 = undefined;
    std.crypto.random.bytes(&secret_key);
    return secret_key;
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z10: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-010").collect();
        assert_eq!(z10.len(), 1, "expected 1 ZIG-010, got {diags:?}");
    }

    #[test]
    fn zig_011_debug_print_in_production_skips_test() {
        let src = r#"
const std = @import("std");
pub fn handle() void {
    std.debug.print("leaked\n", .{});
}
test "debug print ok in test" {
    std.debug.print("ok\n", .{});
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z11: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-011").collect();
        assert_eq!(z11.len(), 1, "expected 1 ZIG-011 outside test, got {diags:?}");
    }

    #[test]
    fn zig_012_page_allocator_in_loop() {
        let src = r#"
const std = @import("std");
pub fn work(items: []const usize) !void {
    const outer = try std.heap.page_allocator.alloc(u8, 64);
    defer std.heap.page_allocator.free(outer);
    for (items) |n| {
        const buf = try std.heap.page_allocator.alloc(u8, n);
        defer std.heap.page_allocator.free(buf);
    }
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        let z12: Vec<_> = diags.iter().filter(|d| d.rule_id == "ZIG-012").collect();
        assert!(!z12.is_empty(), "expected ZIG-012 inside loop, got {diags:?}");
        // Must not flag the outer allocation before the loop
        assert!(z12.iter().all(|d| d.range.start.0 as usize > src.find("for (items)").unwrap()));
    }

    #[test]
    fn suppression_comment_silences_specific_and_wildcard_rules() {
        let src = r#"
pub fn f() void {
    // riffty:ignore[ZIG-001]
    @setRuntimeSafety(false);
    @setRuntimeSafety(false); // riffty:ignore
}
"#;
        let diags = analyze_zig_builtin(FileId(1), src);
        assert!(diags.is_empty(), "expected all suppressed, got {diags:?}");
    }

    #[test]
    fn analyzer_port_skips_test_files_and_is_deterministic() {
        let analyzer = ZigFastAnalyzer::default();
        let files = vec![
            WorkspaceFile {
                file_id: FileId(1),
                path: Path::new("src/main.zig").to_path_buf(),
                relative_path: "src/main.zig".to_string(),
                source: "pub fn f() void { @setRuntimeSafety(false); }\n".to_string(),
            },
            WorkspaceFile {
                file_id: FileId(2),
                path: Path::new("src/main_test.zig").to_path_buf(),
                relative_path: "src/main_test.zig".to_string(),
                source: "pub fn f() void { @setRuntimeSafety(false); }\n".to_string(),
            },
        ];
        let req = AnalyzePassRequest {
            workspace_root: Path::new("."),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let r1 = analyzer.analyze_pass(&req).unwrap();
        let r2 = analyzer.analyze_pass(&req).unwrap();
        assert_eq!(r1.provenance.language, Language::Zig);
        assert_eq!(r1.diagnostics.len(), 1);
        assert_eq!(r1.diagnostics, r2.diagnostics);
    }

    #[test]
    fn custom_zig_refaster_yaml_rule_matches_and_fixes() {
        let yaml = r#"
rules:
  - id: ZIG-CUSTOM-001
    language: zig
    name: zig-ban-old-rand
    severity: warning
    applicability: safe
    message: "Prefer std.Random over deprecated std.rand."
    pattern: 'std.rand.DefaultPrng.init($SEED)'
    replace: 'std.Random.DefaultPrng.init($SEED)'
    fix_title: "Upgrade to std.Random.DefaultPrng"
"#;
        let rules = riffty_adapter_refaster::RefasterYamlRule::zig_rules_from_str(yaml).unwrap();
        assert_eq!(rules.len(), 1);
        let analyzer = ZigFastAnalyzer::with_refaster_rules(rules);
        let src = "const std = @import(\"std\");\npub fn f(s: u64) void { _ = std.rand.DefaultPrng.init(s); }\n";
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: Path::new("src/rng.zig").to_path_buf(),
            relative_path: "src/rng.zig".to_string(),
            source: src.to_string(),
        }];
        let req = AnalyzePassRequest {
            workspace_root: Path::new("."),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let resp = analyzer.analyze_pass(&req).unwrap();
        let custom: Vec<_> = resp
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "ZIG-CUSTOM-001")
            .collect();
        assert_eq!(custom.len(), 1, "got {:?}", resp.diagnostics);
        let fixed = apply_single_edit(src, custom[0]);
        assert!(fixed.contains("std.Random.DefaultPrng.init(s)"));
    }
}
