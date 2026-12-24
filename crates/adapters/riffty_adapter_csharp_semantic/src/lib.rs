use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use riffty_adapter_csharp_fast::{CSharpFastAnalyzer, RuleDoc};
use riffty_adapter_refaster::RefasterYamlRule;
use riffty_core::{
    AnalysisProvenance, AnalysisTier, AnalyzePassRequest, AnalyzePassResponse, Applicability,
    Diagnostic, Edit, FileId, Fix, Language, LanguageAnalyzerPort, Severity, TextRange,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Documentation metadata for all Tier 2 Roslyn semantic C# rules.
pub fn csharp_tier2_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "CS-SEM-001",
            name: "csharp-sem-weak-crypto",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Type-resolved weak cryptography (`System.Security.Cryptography.MD5` / `SHA1`), including aliases and factory calls (CWE-327).",
            rationale: "Uses Roslyn `SemanticModel` symbol resolution to detect MD5/SHA1 even behind type aliases (`using Weak = System.Security.Cryptography.MD5;`) or obsolete `*CryptoServiceProvider`/`*Managed` constructors.",
            bad_example: "using Weak = System.Security.Cryptography.MD5;\nusing var h = Weak.Create();",
            good_example: "using var h = System.Security.Cryptography.SHA256.Create();",
            reference_url: Some("https://cwe.mitre.org/data/definitions/327.html"),
        },
        RuleDoc {
            id: "CS-SEM-002",
            name: "csharp-sem-sync-over-async",
            language: Language::CSharp,
            severity: Severity::Error,
            default_applicability: "ManualOnly",
            summary: "Type-resolved sync-over-async `.Result` / `.Wait()` on `Task`/`Task<T>`/`ValueTask` inside an `async` method.",
            rationale: "Resolves receiver `ITypeSymbol` via Roslyn so only genuine `System.Threading.Tasks.Task` / `ValueTask` blocking calls are flagged, eliminating false positives on non-Task `.Result` properties.",
            bad_example: "public async Task<string> GetAsync(Task<string> t) => t.Result;",
            good_example: "public async Task<string> GetAsync(Task<string> t) => await t;",
            reference_url: Some("https://learn.microsoft.com/en-us/aspnet/core/performance/performance-best-practices#do-not-block-asynchronous-execution"),
        },
        RuleDoc {
            id: "CS-SEM-003",
            name: "csharp-sem-undisposed-local",
            language: Language::CSharp,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Type-resolved `System.IDisposable` local object creation not wrapped in `using`, returned, or explicitly disposed.",
            rationale: "Uses Roslyn `ITypeSymbol.AllInterfaces` to detect leaked `IDisposable` / `IAsyncDisposable` handles (`MemoryStream`, `StreamReader`, `HttpClient`, etc.) that can exhaust file descriptors or unmanaged memory.",
            bad_example: "var ms = new MemoryStream();\nms.WriteByte(1);",
            good_example: "using var ms = new MemoryStream();\nms.WriteByte(1);",
            reference_url: Some("https://learn.microsoft.com/en-us/dotnet/fundamentals/code-analysis/quality-rules/ca2000"),
        },
    ]
}

#[derive(Debug, Clone)]
pub struct CSharpSidecarBundle {
    pub dotnet_bin: PathBuf,
    pub runner_dll: PathBuf,
    /// Optional expected lowercase hex SHA-256 digest of `runner_dll`.
    /// When `Some`, verification is fail-closed before executing `dotnet`.
    pub expected_sha256: Option<String>,
}

/// Computes lowercase hex SHA-256 of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path)
        .map_err(|e| format!("failed to read `{}` for SHA-256: {e}", path.display()))?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Verifies `runner_dll` matches `expected_hex` (case-insensitive SHA-256).
pub fn verify_runner_sha256(runner_dll: &Path, expected_hex: &str) -> Result<(), String> {
    let actual = compute_file_sha256(runner_dll)?;
    let expected = expected_hex.trim().to_ascii_lowercase();
    if actual != expected {
        return Err(format!(
            "SHA-256 mismatch for `{}`: expected {expected}, got {actual}",
            runner_dll.display()
        ));
    }
    Ok(())
}

/// Discovers a locally built `RifftyCSharpRunner.dll` via `RIFFTY_CSHARP_RUNNER` or standard paths.
pub fn discover_csharp_sidecar_bundle() -> Option<CSharpSidecarBundle> {
    let dotnet_bin = std::env::var_os("RIFFTY_DOTNET_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("dotnet"));

    let expected_sha256 = std::env::var("RIFFTY_CSHARP_RUNNER_SHA256")
        .ok()
        .filter(|s| !s.trim().is_empty());

    if let Some(env_dll) = std::env::var_os("RIFFTY_CSHARP_RUNNER") {
        let p = PathBuf::from(env_dll);
        if p.is_file() {
            return Some(CSharpSidecarBundle {
                dotnet_bin,
                runner_dll: p,
                expected_sha256,
            });
        }
    }

    None
}

#[derive(Debug, Serialize)]
struct RunnerInputFile<'a> {
    path: &'a str,
    source: &'a str,
}

#[derive(Debug, Serialize)]
struct RunnerRequest<'a> {
    files: Vec<RunnerInputFile<'a>>,
    root: String,
}

#[derive(Debug, Deserialize)]
struct RunnerEdit {
    start: u32,
    end: u32,
    replacement: String,
}

#[derive(Debug, Deserialize)]
struct RunnerFix {
    title: String,
    applicability: String,
    edits: Vec<RunnerEdit>,
}

#[derive(Debug, Deserialize)]
struct RunnerDiagnostic {
    path: String,
    rule_id: String,
    rule_name: String,
    severity: String,
    start: u32,
    end: u32,
    message: String,
    type_proof: Option<String>,
    fix: Option<RunnerFix>,
}

#[derive(Debug, Deserialize)]
struct RunnerResponse {
    #[allow(dead_code)]
    schema_version: String,
    roslyn_version: String,
    elapsed_ms: u64,
    diagnostics: Vec<RunnerDiagnostic>,
}

/// Tier 2 C# semantic analyzer powered by Roslyn (`riffty-csharp-runner`) with
/// fail-closed SHA-256 verification and graceful fallback to Tier 1 (`CSharpFastAnalyzer`).
#[derive(Default)]
pub struct CSharpSemanticAnalyzer {
    pub bundle: Option<CSharpSidecarBundle>,
    pub fast: CSharpFastAnalyzer,
}

impl CSharpSemanticAnalyzer {
    pub fn new(bundle: Option<CSharpSidecarBundle>, refaster_rules: Vec<RefasterYamlRule>) -> Self {
        Self {
            bundle,
            fast: CSharpFastAnalyzer::with_refaster_rules(refaster_rules),
        }
    }

    fn fallback_tier1(
        &self,
        req: &AnalyzePassRequest<'_>,
        reason: String,
    ) -> Result<AnalyzePassResponse, String> {
        let mut resp = self.fast.analyze_pass(req)?;
        resp.provenance.tier = AnalysisTier::Tier1Syntactic;
        resp.provenance.degraded_reason = Some(reason);
        resp.provenance.remediation_hint = Some(
            "Build `plugins/riffty-csharp-runner` with `dotnet build -c Release` and set `RIFFTY_CSHARP_RUNNER` (plus `RIFFTY_CSHARP_RUNNER_SHA256`) to enable Tier 2 Roslyn semantic analysis."
                .to_string(),
        );
        Ok(resp)
    }

    fn invoke_runner(
        &self,
        bundle: &CSharpSidecarBundle,
        req: &AnalyzePassRequest<'_>,
    ) -> Result<RunnerResponse, String> {
        if !bundle.runner_dll.is_file() {
            return Err(format!(
                "Roslyn runner DLL not found at `{}`",
                bundle.runner_dll.display()
            ));
        }

        if let Some(ref expected) = bundle.expected_sha256 {
            verify_runner_sha256(&bundle.runner_dll, expected)?;
        }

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
        let stdin_json = serde_json::to_vec(&payload)
            .map_err(|e| format!("failed to serialize Roslyn request: {e}"))?;

        let mut cmd = Command::new(&bundle.dotnet_bin);
        cmd.arg(&bundle.runner_dll)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn `{}` for Roslyn sidecar: {e}",
                bundle.dotnet_bin.display()
            )
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(&stdin_json)
                .map_err(|e| format!("failed to write request to Roslyn sidecar stdin: {e}"))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("failed waiting for Roslyn sidecar: {e}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "Roslyn sidecar exited with {}: {}",
                output.status,
                stderr.trim()
            ));
        }

        serde_json::from_slice::<RunnerResponse>(&output.stdout)
            .map_err(|e| format!("failed to parse Roslyn sidecar JSON output: {e}"))
    }
}

fn parse_severity(s: &str) -> Severity {
    match s.to_ascii_lowercase().as_str() {
        "error" => Severity::Error,
        "info" => Severity::Info,
        _ => Severity::Warning,
    }
}

fn parse_applicability(s: &str) -> Applicability {
    match s.to_ascii_lowercase().as_str() {
        "safe" => Applicability::Safe,
        "unsafe" => Applicability::Unsafe,
        _ => Applicability::ManualOnly,
    }
}

impl LanguageAnalyzerPort for CSharpSemanticAnalyzer {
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
        let Some(ref bundle) = self.bundle else {
            return self.fallback_tier1(
                req,
                "Roslyn Tier 2 sidecar bundle not configured".to_string(),
            );
        };

        let runner_resp = match self.invoke_runner(bundle, req) {
            Ok(resp) => resp,
            Err(err) => return self.fallback_tier1(req, err),
        };

        // Run Tier 1 syntactic rules + Refaster YAML rules and combine with Tier 2 Roslyn diagnostics.
        let tier1_resp = self.fast.analyze_pass(req)?;

        let path_to_file_id: HashMap<&str, FileId> = req
            .files
            .iter()
            .map(|wf| (wf.relative_path.as_str(), wf.file_id))
            .collect();

        let mut sem_diags: Vec<Diagnostic> = Vec::new();
        for rd in runner_resp.diagnostics {
            let Some(&file_id) = path_to_file_id.get(rd.path.as_str()) else {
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
                applicability: parse_applicability(&f.applicability),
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
                severity: parse_severity(&rd.severity),
                file_id,
                range,
                message: rd.message,
                fix,
                type_proof: rd.type_proof.map(serde_json::Value::String),
            });
        }

        // Merge Tier 1 diagnostics, letting Tier 2 Roslyn supersede syntactic CS-008
        // (type-proven Task.Result/Wait eliminates non-Task `.Result` false positives)
        // and any overlapping CS-003 span already covered by CS-SEM-001.
        let mut combined = Vec::with_capacity(tier1_resp.diagnostics.len() + sem_diags.len());
        for d in tier1_resp.diagnostics {
            if d.rule_id == "CS-008" {
                continue;
            }
            if d.rule_id == "CS-003"
                && sem_diags
                    .iter()
                    .any(|s| s.file_id == d.file_id && s.rule_id == "CS-SEM-001" && s.range.intersects(d.range))
            {
                continue;
            }
            combined.push(d);
        }
        combined.extend(sem_diags);

        combined.sort_by(|a, b| {
            a.file_id
                .cmp(&b.file_id)
                .then(a.range.start.cmp(&b.range.start))
                .then(a.range.end.cmp(&b.range.end))
                .then(a.rule_id.cmp(&b.rule_id))
        });

        Ok(AnalyzePassResponse {
            diagnostics: combined,
            provenance: AnalysisProvenance {
                language: Language::CSharp,
                tier: AnalysisTier::Tier2Semantic,
                files_analyzed: tier1_resp.provenance.files_analyzed,
                runtime_detail: Some(format!(
                    "Roslyn {} (sidecar {}ms, 3 semantic rules + 12 Tier 1 rules + {} YAML rule(s))",
                    runner_resp.roslyn_version,
                    runner_resp.elapsed_ms,
                    self.fast.refaster_rules.len()
                )),
                degraded_reason: None,
                remediation_hint: None,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    use riffty_core::WorkspaceFile;

    #[test]
    fn catalog_has_3_tier2_rules() {
        assert_eq!(csharp_tier2_rule_catalog().len(), 3);
    }

    #[test]
    fn sha256_verification_passes_and_rejects_tampered_binary() {
        let tmp = std::env::temp_dir().join(format!("riffty-cs-sha-{}", std::process::id()));
        fs::write(&tmp, b"deterministic-roslyn-dll-bytes").unwrap();
        let hash = compute_file_sha256(&tmp).unwrap();
        assert_eq!(hash.len(), 64);
        assert!(verify_runner_sha256(&tmp, &hash).is_ok());
        assert!(verify_runner_sha256(&tmp, &"0".repeat(64)).is_err());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn graceful_fallback_to_tier1_when_runner_missing() {
        let analyzer = CSharpSemanticAnalyzer::new(None, Vec::new());
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/tmp/App.cs"),
            relative_path: "src/App.cs".to_string(),
            source: "using System.Security.Cryptography;\nclass C { void F() { using var h = MD5.Create(); } }\n".to_string(),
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
        assert_eq!(resp.provenance.tier, AnalysisTier::Tier1Syntactic);
        assert!(resp.provenance.degraded_reason.is_some());
        assert!(resp.diagnostics.iter().any(|d| d.rule_id == "CS-003"));
    }

    #[test]
    fn graceful_fallback_to_tier1_when_sha256_mismatch() {
        let tmp = std::env::temp_dir().join(format!("riffty-cs-badsha-{}.dll", std::process::id()));
        fs::write(&tmp, b"fake-dll").unwrap();
        let bundle = CSharpSidecarBundle {
            dotnet_bin: PathBuf::from("dotnet"),
            runner_dll: tmp.clone(),
            expected_sha256: Some("f".repeat(64)),
        };
        let analyzer = CSharpSemanticAnalyzer::new(Some(bundle), Vec::new());
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/tmp/App.cs"),
            relative_path: "src/App.cs".to_string(),
            source: "using System.Security.Cryptography;\nclass C { void F() { using var h = SHA1.Create(); } }\n".to_string(),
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
        assert_eq!(resp.provenance.tier, AnalysisTier::Tier1Syntactic);
        assert!(
            resp.provenance
                .degraded_reason
                .as_deref()
                .unwrap_or("")
                .contains("SHA-256 mismatch")
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn tier2_roslyn_integration_resolves_aliases_task_result_and_idisposable() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let runner_dll = manifest_dir
            .join("../../../plugins/riffty-csharp-runner/bin/Release/net11.0/RifftyCSharpRunner.dll");
        if !runner_dll.is_file() {
            panic!(
                "Expected compiled Roslyn runner at `{}`. Run `dotnet build -c Release` in plugins/riffty-csharp-runner first.",
                runner_dll.display()
            );
        }

        let sha = compute_file_sha256(&runner_dll).unwrap();
        let dotnet_bin = if Path::new("/opt/homebrew/bin/dotnet").is_file() {
            PathBuf::from("/opt/homebrew/bin/dotnet")
        } else {
            PathBuf::from("dotnet")
        };

        let bundle = CSharpSidecarBundle {
            dotnet_bin,
            runner_dll,
            expected_sha256: Some(sha),
        };
        let analyzer = CSharpSemanticAnalyzer::new(Some(bundle), Vec::new());

        let src = r#"
using System.IO;
using System.Threading.Tasks;
using LegacyHash = System.Security.Cryptography.MD5;

class NonTaskResult { public string Result => "safe"; }

class Service {
    public async Task<string> RunAsync(Task<string> pending, NonTaskResult box) {
        using var hash = LegacyHash.Create();
        var leaked = new MemoryStream();
        using var managed = new MemoryStream();
        var safeProp = box.Result;
        pending.Wait();
        return pending.Result + safeProp + leaked.Length + managed.Length + hash.HashSize;
    }
}
"#;
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/tmp/Service.cs"),
            relative_path: "src/Service.cs".to_string(),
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

        let start = Instant::now();
        let resp = analyzer.analyze_pass(&req).unwrap();
        let elapsed_ms = start.elapsed().as_millis();
        eprintln!(
            "Tier 2 Roslyn end-to-end latency: {elapsed_ms}ms | provenance: {:?}",
            resp.provenance
        );

        assert_eq!(resp.provenance.tier, AnalysisTier::Tier2Semantic);
        assert!(resp.provenance.degraded_reason.is_none());

        // CS-SEM-001: Aliased MD5.Create() with Safe fix
        let sem001: Vec<_> = resp
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "CS-SEM-001")
            .collect();
        assert_eq!(sem001.len(), 1, "expected 1 CS-SEM-001, got {:#?}", resp.diagnostics);
        assert_eq!(
            sem001[0].fix.as_ref().unwrap().applicability,
            Applicability::Safe
        );

        // CS-SEM-002: pending.Wait() and pending.Result ONLY (NOT box.Result!)
        let sem002: Vec<_> = resp
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "CS-SEM-002")
            .collect();
        assert_eq!(sem002.len(), 2, "expected 2 CS-SEM-002, got {:#?}", resp.diagnostics);
        // Ensure syntactic CS-008 did NOT false-positive on box.Result
        assert!(resp.diagnostics.iter().all(|d| d.rule_id != "CS-008"));

        // CS-SEM-003: `leaked` MemoryStream ONLY (NOT `managed`)
        let sem003: Vec<_> = resp
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "CS-SEM-003")
            .collect();
        assert_eq!(sem003.len(), 1, "expected 1 CS-SEM-003, got {:#?}", resp.diagnostics);
        assert!(sem003[0].message.contains("leaked"));
    }
}
