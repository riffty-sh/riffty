use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use riffty_adapter_go_fast::{GoFastAnalyzer, RuleDoc};
use riffty_adapter_refaster::RefasterYamlRule;
use riffty_core::{
    AnalysisProvenance, AnalysisTier, AnalyzePassRequest, AnalyzePassResponse, Applicability,
    Diagnostic, Edit, FileId, Fix, Language, LanguageAnalyzerPort, Severity, TextRange,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Documentation metadata for all Tier 2 Go semantic rules (`GO-SEM-001`..`GO-SEM-003`).
pub fn go_tier2_rule_catalog() -> &'static [RuleDoc] {
    &[
        RuleDoc {
            id: "GO-SEM-001",
            name: "go-sem-tls-insecure-skip-verify",
            language: Language::Go,
            severity: Severity::Error,
            default_applicability: "Safe",
            summary: "Type-checked `crypto/tls.Config` disables TLS certificate verification (`InsecureSkipVerify: true`, CWE-295), including via typed variables or indirection.",
            rationale: "Using `go/types` to prove the receiver/struct type is `crypto/tls.Config` eliminates false positives on unrelated structs while catching indirect boolean assignments.",
            bad_example: "skip := true\ncfg.InsecureSkipVerify = skip",
            good_example: "cfg.InsecureSkipVerify = false",
            reference_url: Some("https://cwe.mitre.org/data/definitions/295.html"),
        },
        RuleDoc {
            id: "GO-SEM-002",
            name: "go-sem-unchecked-error",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Type-checked call whose signature returns `error` has its return value ignored.",
            rationale: "Using `go/types` against `types.Universe.Lookup(\"error\")` proves a call returns an `error` value that was completely ignored as a bare expression statement.",
            bad_example: "os.Remove(path)",
            good_example: "if err := os.Remove(path); err != nil { return err }",
            reference_url: Some("https://go.dev/doc/effective_go#errors"),
        },
        RuleDoc {
            id: "GO-SEM-003",
            name: "go-sem-unclosed-resource",
            language: Language::Go,
            severity: Severity::Warning,
            default_applicability: "ManualOnly",
            summary: "Type-checked `*http.Response.Body` or `io.Closer` is never closed in the enclosing function.",
            rationale: "Failing to call `resp.Body.Close()` or `closer.Close()` leaks underlying TCP connections and OS file descriptors.",
            bad_example: "resp, err := http.Get(url)\n_ = resp.StatusCode",
            good_example: "resp, err := http.Get(url)\ndefer resp.Body.Close()",
            reference_url: Some("https://pkg.go.dev/net/http#Client.Do"),
        },
    ]
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read `{}` for SHA-256 verification: {e}", path.display()))?;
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
pub struct GoSemanticAnalyzer {
    /// Path to the compiled `riffty-go-runner` binary. If `None` or missing on disk,
    /// analysis gracefully degrades to Tier 1 (`GoFastAnalyzer`) with `degraded_reason`.
    pub runner_binary: Option<PathBuf>,
    /// Optional pinned lowercase hex SHA-256 digest of `runner_binary`.
    pub expected_sha256: Option<String>,
    /// Embedded Tier 1 analyzer (built-in rules + custom `language: go` Refaster YAML rules).
    pub tier1: GoFastAnalyzer,
}

impl GoSemanticAnalyzer {
    pub fn new(
        runner_binary: Option<PathBuf>,
        expected_sha256: Option<String>,
        refaster_rules: Vec<RefasterYamlRule>,
    ) -> Self {
        Self {
            runner_binary,
            expected_sha256,
            tier1: GoFastAnalyzer::with_refaster_rules(refaster_rules),
        }
    }

    /// Discovers `riffty-go-runner` via `RIFFTY_GO_RUNNER_BIN` env var or sibling of current exe.
    pub fn discover_runner_binary() -> Option<PathBuf> {
        if let Ok(env_path) = std::env::var("RIFFTY_GO_RUNNER_BIN") {
            let p = PathBuf::from(env_path);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
        {
            let candidate = dir.join(if cfg!(windows) {
                "riffty-go-runner.exe"
            } else {
                "riffty-go-runner"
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
    go_version: String,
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
    let json_in =
        serde_json::to_vec(&payload).map_err(|e| format!("failed to serialize runner request: {e}"))?;

    let mut child = Command::new(binary)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn `{}`: {e}", binary.display()))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&json_in)
            .map_err(|e| format!("failed to write request to riffty-go-runner stdin: {e}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed to wait on riffty-go-runner: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "riffty-go-runner exited with status {}: {}",
            output.status,
            stderr.trim()
        ));
    }

    serde_json::from_slice::<RunnerResponse>(&output.stdout)
        .map_err(|e| format!("failed to parse riffty-go-runner JSON output: {e}"))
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

impl LanguageAnalyzerPort for GoSemanticAnalyzer {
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
        let mut tier1_resp = self.tier1.analyze_pass(req)?;

        let Some(ref binary) = self.runner_binary else {
            tier1_resp.provenance.degraded_reason =
                Some("riffty-go-runner binary not configured; degraded to Tier 1 tree-sitter-go".to_string());
            tier1_resp.provenance.remediation_hint = Some(
                "Build `plugins/riffty-go-runner` and set `RIFFTY_GO_RUNNER_BIN` to enable Tier 2 go/types semantic analysis."
                    .to_string(),
            );
            return Ok(tier1_resp);
        };

        if !binary.is_file() {
            tier1_resp.provenance.degraded_reason = Some(format!(
                "riffty-go-runner binary not found at `{}`; degraded to Tier 1 tree-sitter-go",
                binary.display()
            ));
            tier1_resp.provenance.remediation_hint = Some(
                "Build `plugins/riffty-go-runner` (`go build -o riffty-go-runner .`) to enable Tier 2 go/types analysis."
                    .to_string(),
            );
            return Ok(tier1_resp);
        }

        if let Some(ref expected) = self.expected_sha256
            && let Err(err) = verify_binary_sha256(binary, expected)
        {
            tier1_resp.provenance.degraded_reason =
                Some(format!("{err}; degraded fail-closed to Tier 1 tree-sitter-go"));
            tier1_resp.provenance.remediation_hint = Some(
                "Re-verify or rebuild `riffty-go-runner` so its SHA-256 matches the pinned digest."
                    .to_string(),
            );
            return Ok(tier1_resp);
        }

        let runner_resp = match invoke_runner(binary, req) {
            Ok(r) => r,
            Err(err) => {
                tier1_resp.provenance.degraded_reason =
                    Some(format!("{err}; degraded to Tier 1 tree-sitter-go"));
                tier1_resp.provenance.remediation_hint = Some(
                    "Check `riffty-go-runner` stderr and Go toolchain availability.".to_string(),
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

        // Deduplicate Tier 1 GO-001 when Tier 2 GO-SEM-001 proved the exact same span.
        let sem001_spans: Vec<(FileId, TextRange)> = sem_diags
            .iter()
            .filter(|d| d.rule_id == "GO-SEM-001")
            .map(|d| (d.file_id, d.range))
            .collect();
        tier1_resp.diagnostics.retain(|d| {
            !(d.rule_id == "GO-001"
                && sem001_spans
                    .iter()
                    .any(|&(fid, r)| fid == d.file_id && r == d.range))
        });

        tier1_resp.diagnostics.extend(sem_diags);
        tier1_resp.diagnostics.sort_by(|a, b| {
            a.file_id
                .cmp(&b.file_id)
                .then(a.range.start.cmp(&b.range.start))
                .then(a.range.end.cmp(&b.range.end))
                .then(a.rule_id.cmp(&b.rule_id))
        });

        let go_ver = if runner_resp.go_version.is_empty() {
            "go/types".to_string()
        } else {
            runner_resp.go_version
        };

        Ok(AnalyzePassResponse {
            diagnostics: tier1_resp.diagnostics,
            provenance: AnalysisProvenance {
                language: Language::Go,
                tier: AnalysisTier::Tier2Semantic,
                files_analyzed: tier1_resp.provenance.files_analyzed,
                runtime_detail: Some(format!(
                    "riffty-go-runner ({go_ver} · go/types, {}ms) + tree-sitter-go (12 Tier 1 + 3 Tier 2 rules)",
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

    use super::{GoSemanticAnalyzer, compute_file_sha256, go_tier2_rule_catalog};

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
        let cat = go_tier2_rule_catalog();
        assert_eq!(cat.len(), 3);
        assert_eq!(cat[0].id, "GO-SEM-001");
        assert_eq!(cat[1].id, "GO-SEM-002");
        assert_eq!(cat[2].id, "GO-SEM-003");
    }

    #[test]
    fn degrades_gracefully_to_tier1_when_runner_missing() {
        let analyzer = GoSemanticAnalyzer::new(
            Some(PathBuf::from("/nonexistent/riffty-go-runner")),
            None,
            Vec::new(),
        );
        let src = "package main\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\n";
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/main.go"),
            relative_path: "main.go".to_string(),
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
        assert_eq!(resp.provenance.language, Language::Go);
        assert!(resp.provenance.degraded_reason.is_some());
        assert!(resp.diagnostics.iter().any(|d| d.rule_id == "GO-001"));
    }

    #[test]
    fn degrades_fail_closed_on_sha256_mismatch() {
        let bin = workspace_root_from_manifest().join("target/riffty-go-runner");
        if !bin.is_file() {
            return;
        }
        let analyzer = GoSemanticAnalyzer::new(
            Some(bin),
            Some("0000000000000000000000000000000000000000000000000000000000000000".to_string()),
            Vec::new(),
        );
        let src = "package main\nimport \"crypto/tls\"\nfunc f() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }\n";
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/main.go"),
            relative_path: "main.go".to_string(),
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
        let resp = analyzer.analyze_pass(&req).expect("sha256 fallback");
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
    fn live_tier2_semantic_sidecar_integration_with_sha256() {
        let bin = workspace_root_from_manifest().join("target/riffty-go-runner");
        assert!(
            bin.is_file(),
            "expected compiled riffty-go-runner at `{}`",
            bin.display()
        );
        let digest = compute_file_sha256(&bin).expect("sha256");
        let analyzer = GoSemanticAnalyzer::new(Some(bin), Some(digest), Vec::new());

        let src = r#"package main

import (
	"crypto/tls"
	"net/http"
	"os"
)

func indirectTLS(cfg *tls.Config) *tls.Config {
	skip := true
	cfg.InsecureSkipVerify = skip
	return &tls.Config{InsecureSkipVerify: true}
}

func uncheckedErr() {
	os.Remove("/tmp/demo-file")
}

func leakResp() error {
	resp, err := http.Get("https://example.com")
	if err != nil {
		return err
	}
	_ = resp.StatusCode
	return nil
}
"#;
        let files = vec![WorkspaceFile {
            file_id: FileId(1),
            path: PathBuf::from("/workspace/service.go"),
            relative_path: "service.go".to_string(),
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
        let elapsed = t0.elapsed();

        assert_eq!(resp.provenance.tier, AnalysisTier::Tier2Semantic);
        assert!(resp.provenance.degraded_reason.is_none());

        let sem001: Vec<_> = resp
            .diagnostics
            .iter()
            .filter(|d| d.rule_id == "GO-SEM-001")
            .collect();
        assert_eq!(
            sem001.len(),
            2,
            "expected 2 GO-SEM-001 (indirect + direct), got: {:#?}",
            resp.diagnostics
        );
        assert!(
            sem001
                .iter()
                .any(|d| d.fix.as_ref().is_some_and(|f| f.applicability == Applicability::Safe)),
            "expected safe autofix on direct GO-SEM-001"
        );
        assert!(
            resp.diagnostics.iter().any(|d| d.rule_id == "GO-SEM-002"),
            "expected GO-SEM-002 for unchecked os.Remove"
        );
        assert!(
            resp.diagnostics.iter().any(|d| d.rule_id == "GO-SEM-003"),
            "expected GO-SEM-003 for unclosed http.Response.Body"
        );
        eprintln!(
            "GO-M3 Tier 2 live integration latency: {}ms ({:?})",
            elapsed.as_millis(),
            resp.provenance.runtime_detail
        );
    }
}
