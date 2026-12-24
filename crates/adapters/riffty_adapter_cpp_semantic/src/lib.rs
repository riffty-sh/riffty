use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use riffty_adapter_cpp_fast::{CppFastAnalyzer, RuleDoc};
use riffty_adapter_refaster::RefasterYamlRule;
use riffty_core::{
    AnalysisProvenance, AnalysisTier, AnalyzePassRequest, AnalyzePassResponse, Applicability,
    Diagnostic, Edit, FileId, Fix, Language, LanguageAnalyzerPort, Severity, TextRange,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Documentation metadata for all Tier 2 C++ semantic rules (`CPP-SEM-001`..`CPP-SEM-003`).
pub fn cpp_tier2_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "CPP-SEM-001",
            name: "cpp-sem-weak-or-unsafe-api",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Clang semantic AST resolved weak cryptographic digest (`EVP_md5`/`EVP_sha1`) or unbounded C API (`gets`/`strcpy`/`strcat`/`sprintf`/`vsprintf`), including through macros and type aliases (CWE-327 / CWE-120).",
            rationale: "Using Clang's preprocessor and semantic AST resolves macro-wrapped and aliased calls to banned APIs without false positives on unrelated identifiers.",
            bad_example: "#define WEAK_HASH() EVP_md5()\nconst EVP_MD* md = WEAK_HASH();",
            good_example: "const EVP_MD* md = EVP_sha256();",
            reference_url: Some("https://cwe.mitre.org/data/definitions/327.html"),
        },
        RuleDoc {
            id: "CPP-SEM-002",
            name: "cpp-sem-clang-diagnostic",
            language: Language::Cpp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Clang semantic frontend detected a security or memory-safety defect (`-Wformat-security`, `-Wuninitialized`, `-Wreturn-stack-address`, `-Wsizeof-pointer-memaccess`, `-Wdangling`, `-Wuse-after-free`, `-Warray-bounds`).",
            rationale: "Compiler-verified semantic diagnostics catch format-string vulnerabilities, dangling stack pointers, and uninitialized reads with full C++ type and control-flow resolution.",
            bad_example: "void log(const char* msg) { std::printf(msg); }",
            good_example: "void log(const char* msg) { std::printf(\"%s\", msg); }",
            reference_url: Some("https://cwe.mitre.org/data/definitions/134.html"),
        },
        RuleDoc {
            id: "CPP-SEM-003",
            name: "cpp-sem-unmanaged-raw-new",
            language: Language::Cpp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Clang AST verified raw `CXXNewExpr` heap allocation without a smart pointer wrapper (`std::unique_ptr`/`std::shared_ptr`) or matching `delete` in function scope (CWE-401).",
            rationale: "Unmanaged raw `new` allocations leak memory on early returns or exceptions. Prefer `std::make_unique<T>(...)` or `std::make_shared<T>(...)`.",
            bad_example: "int* p = new int(42);",
            good_example: "auto p = std::make_unique<int>(42);",
            reference_url: Some("https://cwe.mitre.org/data/definitions/401.html"),
        },
    ]
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read `{}` for SHA-256 verification: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Verifies `binary_path` against `expected_sha256` (case-insensitive hex).
pub fn verify_binary_sha256(binary_path: &Path, expected_sha256: &str) -> Result<(), String> {
    let actual = compute_file_sha256(binary_path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        return Err(format!(
            "SHA-256 mismatch for `{}`: expected {}, got {}",
            binary_path.display(),
            expected_sha256.trim(),
            actual
        ));
    }
    Ok(())
}

#[derive(Default)]
pub struct CppSemanticAnalyzer {
    /// Path to the compiled `riffty-cpp-runner` binary. If `None` or missing on disk,
    /// analysis gracefully degrades to Tier 1 (`CppFastAnalyzer`) with `degraded_reason`.
    pub runner_binary: Option<PathBuf>,
    /// Optional pinned lowercase hex SHA-256 digest of `runner_binary`.
    pub expected_sha256: Option<String>,
    /// Embedded Tier 1 analyzer (built-in rules + custom `language: cpp` Refaster YAML rules).
    pub tier1: CppFastAnalyzer,
}

impl CppSemanticAnalyzer {
    pub fn new(
        runner_binary: Option<PathBuf>,
        expected_sha256: Option<String>,
        refaster_rules: Vec<RefasterYamlRule>,
    ) -> Self {
        Self {
            runner_binary,
            expected_sha256,
            tier1: CppFastAnalyzer::with_refaster_rules(refaster_rules),
        }
    }

    /// Discovers `riffty-cpp-runner` via `RIFFTY_CPP_RUNNER_BIN` env var or sibling of current exe.
    pub fn discover_runner_binary() -> Option<PathBuf> {
        if let Ok(env_path) = std::env::var("RIFFTY_CPP_RUNNER_BIN") {
            let p = PathBuf::from(env_path);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let candidate = dir.join(if cfg!(windows) {
                "riffty-cpp-runner.exe"
            } else {
                "riffty-cpp-runner"
            });
            if candidate.is_file() {
                return Some(candidate);
            }
        }
        None
    }
}

#[derive(Serialize)]
struct RunnerInputFile<'a> {
    path: &'a str,
    source: &'a str,
}

#[derive(Serialize)]
struct RunnerRequest<'a> {
    files: Vec<RunnerInputFile<'a>>,
    root: String,
}

#[derive(Deserialize)]
struct RunnerEdit {
    start: u32,
    end: u32,
    replacement: String,
}

#[derive(Deserialize)]
struct RunnerFix {
    title: String,
    applicability: String,
    edits: Vec<RunnerEdit>,
}

#[derive(Deserialize)]
struct RunnerDiagnostic {
    path: String,
    rule_id: String,
    rule_name: String,
    severity: String,
    start: u32,
    end: u32,
    message: String,
    #[serde(default)]
    type_proof: Option<String>,
    #[serde(default)]
    fix: Option<RunnerFix>,
}

#[derive(Deserialize)]
struct RunnerResponse {
    diagnostics: Vec<RunnerDiagnostic>,
    #[serde(default)]
    elapsed_ms: u64,
    #[serde(default)]
    clang_version: String,
}

fn invoke_runner(
    binary: &Path,
    req: &AnalyzePassRequest<'_>,
) -> Result<RunnerResponse, String> {
    let payload = RunnerRequest {
        files: req
            .files
            .iter()
            .map(|wf| RunnerInputFile {
                path: &wf.relative_path,
                source: &wf.source,
            })
            .collect(),
        root: req.workspace_root.display().to_string(),
    };
    let json_in = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize runner request: {e}"))?;

    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn `{}`: {e}", binary.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&json_in)
            .map_err(|e| format!("failed to write request to riffty-cpp-runner stdin: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed to wait on riffty-cpp-runner: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "riffty-cpp-runner exited with status {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    serde_json::from_slice::<RunnerResponse>(&output.stdout)
        .map_err(|e| format!("failed to parse riffty-cpp-runner JSON output: {e}"))
}

fn map_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "error" => Severity::Error,
        "info" => Severity::Info,
        _ => Severity::Warning,
    }
}

fn map_applicability(s: &str) -> Applicability {
    match s.to_ascii_lowercase().as_str() {
        "safe" => Applicability::Safe,
        "unsafe" => Applicability::Unsafe,
        _ => Applicability::ManualOnly,
    }
}

impl LanguageAnalyzerPort for CppSemanticAnalyzer {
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
        let mut tier1_resp = self.tier1.analyze_pass(req)?;

        let Some(ref binary) = self.runner_binary else {
            tier1_resp.provenance.degraded_reason = Some(
                "riffty-cpp-runner binary not configured; degraded to Tier 1 tree-sitter-cpp"
                    .to_string(),
            );
            tier1_resp.provenance.remediation_hint = Some(
                "Build `plugins/riffty-cpp-runner` with clang++ and set `RIFFTY_CPP_RUNNER_BIN` to enable Tier 2 Clang semantic analysis."
                    .to_string(),
            );
            return Ok(tier1_resp);
        };

        if !binary.is_file() {
            tier1_resp.provenance.degraded_reason = Some(format!(
                "riffty-cpp-runner binary not found at `{}`; degraded to Tier 1 tree-sitter-cpp",
                binary.display()
            ));
            tier1_resp.provenance.remediation_hint = Some(
                "Build `plugins/riffty-cpp-runner` (`clang++ -std=c++20 -O2 main.cpp -o riffty-cpp-runner`) to enable Tier 2 Clang analysis."
                    .to_string(),
            );
            return Ok(tier1_resp);
        }

        if let Some(ref expected) = self.expected_sha256
            && let Err(err) = verify_binary_sha256(binary, expected)
        {
            tier1_resp.provenance.degraded_reason =
                Some(format!("{err}; degraded fail-closed to Tier 1 tree-sitter-cpp"));
            tier1_resp.provenance.remediation_hint = Some(
                "Re-verify or rebuild `riffty-cpp-runner` so its SHA-256 matches the pinned digest."
                    .to_string(),
            );
            return Ok(tier1_resp);
        }

        let runner_resp = match invoke_runner(binary, req) {
            Ok(r) => r,
            Err(err) => {
                tier1_resp.provenance.degraded_reason =
                    Some(format!("{err}; degraded to Tier 1 tree-sitter-cpp"));
                tier1_resp.provenance.remediation_hint = Some(
                    "Check `riffty-cpp-runner` stderr and LLVM/Clang (`clang++`) availability."
                        .to_string(),
                );
                return Ok(tier1_resp);
            }
        };

        let path_to_id: HashMap<&str, FileId> = req
            .files
            .iter()
            .map(|wf| (wf.relative_path.as_str(), wf.file_id))
            .collect();

        let mut sem_diags = Vec::with_capacity(runner_resp.diagnostics.len());
        for rd in runner_resp.diagnostics {
            let Some(&file_id) = path_to_id.get(rd.path.as_str()) else {
                continue;
            };
            let range = TextRange::new(rd.start, rd.end);
            if let Some(scopes) = req.scoped_ranges {
                let allowed = scopes.get(&file_id).map(Vec::as_slice).unwrap_or(&[]);
                if !allowed.iter().any(|sp| sp.intersects(range)) {
                    continue;
                }
            }
            let fix = rd.fix.map(|f| Fix {
                title: f.title,
                applicability: map_applicability(&f.applicability),
                edits: f
                    .edits
                    .into_iter()
                    .map(|e| Edit {
                        range: TextRange::new(e.start, e.end),
                        replacement: e.replacement,
                    })
                    .collect(),
                required_imports: Vec::new(),
            });
            sem_diags.push(Diagnostic {
                rule_id: rd.rule_id,
                rule_name: rd.rule_name,
                severity: map_severity(&rd.severity),
                file_id,
                range,
                message: rd.message,
                type_proof: rd.type_proof.map(serde_json::Value::String),
                fix,
            });
        }

        // Deduplicate Tier 1 diagnostics when Tier 2 semantic rules proved the exact same span.
        let sem001_spans: Vec<(FileId, TextRange)> = sem_diags
            .iter()
            .filter(|d| d.rule_id == "CPP-SEM-001")
            .map(|d| (d.file_id, d.range))
            .collect();
        let sem003_spans: Vec<(FileId, TextRange)> = sem_diags
            .iter()
            .filter(|d| d.rule_id == "CPP-SEM-003")
            .map(|d| (d.file_id, d.range))
            .collect();
        tier1_resp.diagnostics.retain(|d| {
            let dup_api = matches!(
                d.rule_id.as_str(),
                "CPP-001" | "CPP-002" | "CPP-003" | "CPP-006"
            ) && sem001_spans
                .iter()
                .any(|&(fid, r)| fid == d.file_id && r == d.range);
            let dup_new = d.rule_id == "CPP-007"
                && sem003_spans
                    .iter()
                    .any(|&(fid, r)| fid == d.file_id && r == d.range);
            !(dup_api || dup_new)
        });

        tier1_resp.diagnostics.extend(sem_diags);
        tier1_resp.diagnostics.sort_by(|a, b| {
            a.file_id
                .cmp(&b.file_id)
                .then(a.range.start.cmp(&b.range.start))
                .then(a.range.end.cmp(&b.range.end))
                .then(a.rule_id.cmp(&b.rule_id))
        });

        let clang_ver = if runner_resp.clang_version.is_empty() {
            "clang++".to_string()
        } else {
            runner_resp.clang_version
        };

        Ok(AnalyzePassResponse {
            diagnostics: tier1_resp.diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Cpp,
                tier: AnalysisTier::Tier2Semantic,
                files_analyzed: tier1_resp.provenance.files_analyzed,
                runtime_detail: Some(format!(
                    "riffty-cpp-runner ({clang_ver}, {}ms) + tree-sitter-cpp (12 Tier 1 + 3 Tier 2 rules)",
                    runner_resp.elapsed_ms
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Instant;

    use riffty_core::{
        AnalysisTier, AnalyzePassRequest, Applicability, FileId, Language, LanguageAnalyzerPort,
        WorkspaceFile,
    };

    use super::{CppSemanticAnalyzer, compute_file_sha256, cpp_tier2_rule_catalog};

    fn workspace_root_from_manifest() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf()
    }

    #[test]
    fn tier2_catalog_has_all_3_rules() {
        let cat = cpp_tier2_rule_catalog();
        assert_eq!(cat.len(), 3);
        assert_eq!(cat[0].id, "CPP-SEM-001");
        assert_eq!(cat[1].id, "CPP-SEM-002");
        assert_eq!(cat[2].id, "CPP-SEM-003");
    }

    #[test]
    fn degrades_gracefully_to_tier1_when_runner_missing() {
        let analyzer = CppSemanticAnalyzer::new(
            Some(PathBuf::from("/nonexistent/riffty-cpp-runner")),
            None,
            Vec::new(),
        );
        let src = "const void* f() { return EVP_md5(); }\n";
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/crypto.cpp"),
            relative_path: "crypto.cpp".to_string(),
            source: src.to_string(),
        }];
        let req = AnalyzePassRequest {
            workspace_root: std::path::Path::new("/workspace"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let resp = analyzer.analyze_pass(&req).expect("fallback must succeed");
        assert_eq!(resp.provenance.tier, AnalysisTier::Tier1Syntactic);
        assert_eq!(resp.provenance.language, Language::Cpp);
        assert!(resp.provenance.degraded_reason.is_some());
        assert!(resp.provenance.remediation_hint.is_some());
        assert!(resp.diagnostics.iter().any(|d| d.rule_id == "CPP-006"));
    }

    #[test]
    fn degrades_fail_closed_on_sha256_mismatch() {
        let bin = workspace_root_from_manifest().join("target/riffty-cpp-runner");
        if !bin.is_file() {
            return;
        }
        let analyzer = CppSemanticAnalyzer::new(
            Some(bin),
            Some("0000000000000000000000000000000000000000000000000000000000000000".to_string()),
            Vec::new(),
        );
        let src = "const void* f() { return EVP_md5(); }\n";
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/crypto.cpp"),
            relative_path: "crypto.cpp".to_string(),
            source: src.to_string(),
        }];
        let req = AnalyzePassRequest {
            workspace_root: std::path::Path::new("/workspace"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let resp = analyzer
            .analyze_pass(&req)
            .expect("sha256 mismatch must degrade fail-closed");
        assert_eq!(resp.provenance.tier, AnalysisTier::Tier1Syntactic);
        assert!(
            resp.provenance
                .degraded_reason
                .as_deref()
                .unwrap_or("")
                .contains("SHA-256 mismatch")
        );
    }

    #[test]
    fn live_clang_runner_verifies_sha256_and_emits_all_three_semantic_rules() {
        let bin = workspace_root_from_manifest().join("target/riffty-cpp-runner");
        if !bin.is_file() {
            return;
        }
        let sha = compute_file_sha256(&bin).expect("sha256");
        let analyzer = CppSemanticAnalyzer::new(Some(bin), Some(sha), Vec::new());

        let src = r#"
#include <cstdio>
struct EVP_MD {};
const EVP_MD* EVP_md5();
#define WEAK_DIGEST() EVP_md5()

int* audit_me(const char* user_fmt) {
    const EVP_MD* direct = EVP_md5();
    const EVP_MD* macro_call = WEAK_DIGEST();
    (void)direct;
    (void)macro_call;
    std::printf(user_fmt);
    int* leaked = new int(42);
    return leaked;
}
"#;
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/audit.cpp"),
            relative_path: "audit.cpp".to_string(),
            source: src.to_string(),
        }];
        let req = AnalyzePassRequest {
            workspace_root: std::path::Path::new("/workspace"),
            files: &files,
            rules_paths: &[],
            scoped_ranges: None,
            allow_unsafe: false,
            pass_index: 0,
        };
        let t0 = Instant::now();
        let resp = analyzer.analyze_pass(&req).expect("tier 2 pass");
        let _elapsed = t0.elapsed().as_millis();

        assert_eq!(resp.provenance.tier, AnalysisTier::Tier2Semantic);
        assert_eq!(resp.provenance.language, Language::Cpp);
        assert!(resp.provenance.degraded_reason.is_none());

        let sem1: Vec<_> = resp
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "CPP-SEM-001")
            .collect();
        assert_eq!(
            sem1.len(),
            2,
            "expected 2 CPP-SEM-001 (direct + macro-expanded), got: {:#?}",
            resp.diagnostics
        );
        // Direct EVP_md5() must carry Safe autofix
        assert!(sem1.iter().any(|d| {
            d.fix
                .as_ref()
                .is_some_and(|f| f.applicability == Applicability::Safe && f.edits[0].replacement == "EVP_sha256()")
        }));
        // Tier 1 CPP-006 on the direct span must be deduplicated
        assert!(
            !resp.diagnostics.iter().any(|d| d.rule_id == "CPP-006"),
            "expected Tier 1 CPP-006 to be deduplicated against CPP-SEM-001"
        );
        assert!(
            resp.diagnostics.iter().any(|d| d.rule_id == "CPP-SEM-002"),
            "expected CPP-SEM-002 format-security diagnostic"
        );
        assert!(
            resp.diagnostics.iter().any(|d| d.rule_id == "CPP-SEM-003"),
            "expected CPP-SEM-003 unmanaged raw new diagnostic"
        );
    }
}
