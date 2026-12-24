use std::fs;
use std::path::Path;

use crate::model::{GateStatus, RuntimeApplicability, RuntimeReport};

/// Extract an XML tag's inner text (first non-empty occurrence), e.g. `<java.version>17</java.version>`.
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    if val.is_empty() || val.starts_with("${") {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_major_java_version(raw: &str) -> Option<u32> {
    let cleaned = raw.trim().trim_start_matches("1.");
    cleaned
        .split(|c: char| !c.is_ascii_digit())
        .find(|s| !s.is_empty())
        .and_then(|s| s.parse::<u32>().ok())
}

fn detect_java_runtime(repo_root: &Path) -> Option<(String, Option<u32>, String)> {
    let pom = repo_root.join("pom.xml");
    if pom.is_file() {
        if let Ok(xml) = fs::read_to_string(&pom) {
            for tag in [
                "maven.compiler.release",
                "maven.compiler.target",
                "maven.compiler.source",
                "java.version",
                "release",
            ] {
                if let Some(v) = extract_xml_tag(&xml, tag) {
                    let major = parse_major_java_version(&v);
                    return Some((format!("JDK {v}"), major, "pom.xml".to_string()));
                }
            }
            return Some((
                "JDK (unspecified in pom.xml)".to_string(),
                None,
                "pom.xml".to_string(),
            ));
        }
    }

    for gradle_name in ["build.gradle.kts", "build.gradle"] {
        let gradle = repo_root.join(gradle_name);
        if gradle.is_file() {
            if let Ok(text) = fs::read_to_string(&gradle) {
                for line in text.lines() {
                    if line.contains("JavaLanguageVersion.of(")
                        || line.contains("sourceCompatibility")
                    {
                        if let Some(major) = parse_major_java_version(line) {
                            return Some((
                                format!("JDK {major}"),
                                Some(major),
                                gradle_name.to_string(),
                            ));
                        }
                    }
                }
                return Some((
                    "JDK (unspecified in gradle)".to_string(),
                    None,
                    gradle_name.to_string(),
                ));
            }
        }
    }
    None
}

fn detect_python_runtime(repo_root: &Path) -> Option<(String, String)> {
    let pyproject = repo_root.join("pyproject.toml");
    if pyproject.is_file() {
        if let Ok(content) = fs::read_to_string(&pyproject) {
            if let Ok(val) = content.parse::<toml::Value>() {
                if let Some(req) = val
                    .get("project")
                    .and_then(|p| p.get("requires-python"))
                    .and_then(|v| v.as_str())
                {
                    return Some((format!("Python {req}"), "pyproject.toml".to_string()));
                }
            }
            return Some((
                "Python (unspecified in pyproject.toml)".to_string(),
                "pyproject.toml".to_string(),
            ));
        }
    }
    None
}

fn detect_node_runtime(repo_root: &Path) -> Option<(String, String)> {
    let pkg = repo_root.join("package.json");
    if pkg.is_file() {
        if let Ok(content) = fs::read_to_string(&pkg) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(node) = val
                    .get("engines")
                    .and_then(|e| e.get("node"))
                    .and_then(|v| v.as_str())
                {
                    return Some((format!("Node {node}"), "package.json".to_string()));
                }
            }
            return Some((
                "Node (unspecified in package.json)".to_string(),
                "package.json".to_string(),
            ));
        }
    }
    None
}

fn detect_rust_runtime(repo_root: &Path) -> Option<(String, String)> {
    let cargo = repo_root.join("Cargo.toml");
    if !cargo.is_file() {
        return None;
    }
    let text = fs::read_to_string(&cargo).ok()?;
    let mut rust_version: Option<String> = None;
    let mut edition: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if rust_version.is_none()
            && let Some(rest) = trimmed.strip_prefix("rust-version")
            && let Some((_, val)) = rest.split_once('=')
        {
            let v = val.trim().trim_matches('"').trim_matches('\'');
            if !v.is_empty() && !v.contains("workspace") {
                rust_version = Some(v.to_string());
            }
        }
        if edition.is_none()
            && let Some(rest) = trimmed.strip_prefix("edition")
            && let Some((_, val)) = rest.split_once('=')
        {
            let v = val.trim().trim_matches('"').trim_matches('\'');
            if !v.is_empty() && !v.contains("workspace") {
                edition = Some(v.to_string());
            }
        }
    }
    let label = match (rust_version, edition) {
        (Some(rv), Some(ed)) => format!("Rust {rv} (edition {ed})"),
        (Some(rv), None) => format!("Rust {rv}"),
        (None, Some(ed)) => format!("Rust (edition {ed})"),
        (None, None) => "Rust (unspecified in Cargo.toml)".to_string(),
    };
    Some((label, "Cargo.toml".to_string()))
}

fn detect_go_runtime(repo_root: &Path) -> Option<(String, String)> {
    for manifest_name in ["go.work", "go.mod"] {
        let path = repo_root.join(manifest_name);
        if !path.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let mut go_version: Option<String> = None;
        let mut toolchain: Option<String> = None;
        for line in text.lines() {
            let trimmed = line.split("//").next().unwrap_or("").trim();
            if go_version.is_none()
                && let Some(rest) = trimmed.strip_prefix("go ")
            {
                let v = rest.trim();
                if !v.is_empty() {
                    go_version = Some(v.to_string());
                }
            }
            if toolchain.is_none()
                && let Some(rest) = trimmed.strip_prefix("toolchain ")
            {
                let tc = rest.trim();
                if !tc.is_empty() {
                    toolchain = Some(tc.to_string());
                }
            }
        }
        let label = match (go_version, toolchain) {
            (Some(v), Some(tc)) => format!("Go {v} (toolchain {tc})"),
            (Some(v), None) => format!("Go {v}"),
            (None, Some(tc)) => format!("Go (toolchain {tc})"),
            (None, None) => format!("Go (unspecified in {manifest_name})"),
        };
        return Some((label, manifest_name.to_string()));
    }
    None
}

/// Gate 2: Deterministic target-runtime applicability check against project manifests.
pub fn check_target_runtime(repo_root: &Path, rule_id: Option<&str>) -> RuntimeReport {
    let rule_upper = rule_id.unwrap_or("").to_ascii_uppercase();

    if let Some((declared, manifest)) = detect_rust_runtime(repo_root) {
        return RuntimeReport {
            status: GateStatus::Pass,
            applicability: RuntimeApplicability::ActiveOnTargetRuntime,
            detected_ecosystem: Some("rust".to_string()),
            declared_runtime: Some(declared.clone()),
            manifest_path: Some(manifest),
            detail: format!("Target Rust runtime `{declared}` detected via Cargo.toml."),
        };
    }

    if let Some((declared, manifest)) = detect_go_runtime(repo_root) {
        return RuntimeReport {
            status: GateStatus::Pass,
            applicability: RuntimeApplicability::ActiveOnTargetRuntime,
            detected_ecosystem: Some("go".to_string()),
            declared_runtime: Some(declared.clone()),
            manifest_path: Some(manifest.clone()),
            detail: format!("Target Go runtime `{declared}` detected via {manifest}."),
        };
    }

    if let Some((declared, major_jdk, manifest)) = detect_java_runtime(repo_root) {
        // JEP 400 made UTF-8 the default charset starting in JDK 18.
        if rule_upper.contains("CHARSET") || rule_upper.contains("UTF8") {
            return match major_jdk {
                Some(v) if v >= 18 => RuntimeReport {
                    status: GateStatus::Warn,
                    applicability: RuntimeApplicability::DefensiveOnly,
                    detected_ecosystem: Some("java".to_string()),
                    declared_runtime: Some(declared.clone()),
                    manifest_path: Some(manifest),
                    detail: format!(
                        "{declared} defaults to UTF-8 (JEP 400, JDK 18+); explicit StandardCharsets.UTF_8 is defensive unless `-Dfile.encoding` is overridden."
                    ),
                },
                Some(v) => RuntimeReport {
                    status: GateStatus::Pass,
                    applicability: RuntimeApplicability::ActiveOnTargetRuntime,
                    detected_ecosystem: Some("java".to_string()),
                    declared_runtime: Some(declared.clone()),
                    manifest_path: Some(manifest),
                    detail: format!(
                        "{declared} (JDK {v} < 18) uses the OS platform default charset (e.g., Windows-1252); implicit charset bug is active on target runtime."
                    ),
                },
                None => RuntimeReport {
                    status: GateStatus::Pass,
                    applicability: RuntimeApplicability::ActiveOnTargetRuntime,
                    detected_ecosystem: Some("java".to_string()),
                    declared_runtime: Some(declared),
                    manifest_path: Some(manifest),
                    detail: "Java manifest found without pinned JDK version; charset rule treated as active.".to_string(),
                },
            };
        }

        return RuntimeReport {
            status: GateStatus::Pass,
            applicability: RuntimeApplicability::ActiveOnTargetRuntime,
            detected_ecosystem: Some("java".to_string()),
            declared_runtime: Some(declared.clone()),
            manifest_path: Some(manifest),
            detail: format!("Rule applies cleanly on declared Java target runtime ({declared})."),
        };
    }

    if let Some((declared, manifest)) = detect_python_runtime(repo_root) {
        return RuntimeReport {
            status: GateStatus::Pass,
            applicability: RuntimeApplicability::ActiveOnTargetRuntime,
            detected_ecosystem: Some("python".to_string()),
            declared_runtime: Some(declared.clone()),
            manifest_path: Some(manifest),
            detail: format!("Rule applies on declared Python target runtime ({declared})."),
        };
    }

    if let Some((declared, manifest)) = detect_node_runtime(repo_root) {
        return RuntimeReport {
            status: GateStatus::Pass,
            applicability: RuntimeApplicability::ActiveOnTargetRuntime,
            detected_ecosystem: Some("javascript".to_string()),
            declared_runtime: Some(declared.clone()),
            manifest_path: Some(manifest),
            detail: format!("Rule applies on declared JS/TS target runtime ({declared})."),
        };
    }

    RuntimeReport {
        status: GateStatus::Warn,
        applicability: RuntimeApplicability::Unknown,
        detected_ecosystem: None,
        declared_runtime: None,
        manifest_path: None,
        detail: "No pom.xml, build.gradle, pyproject.toml, package.json, Cargo.toml, go.mod, or go.work found at repo root."
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_go_mod_and_go_work_runtimes() {
        let tmp = std::env::temp_dir().join(format!(
            "riffty-verify-go-rt-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        fs::write(tmp.join("go.mod"), "module example.com/app\n\ngo 1.24.2\n").unwrap();
        let report = check_target_runtime(&tmp, None);
        assert_eq!(report.detected_ecosystem.as_deref(), Some("go"));
        assert_eq!(report.declared_runtime.as_deref(), Some("Go 1.24.2"));
        assert_eq!(report.manifest_path.as_deref(), Some("go.mod"));

        fs::write(
            tmp.join("go.work"),
            "go 1.24.2\ntoolchain go1.24.2\n\nuse ./svc\n",
        )
        .unwrap();
        let work_report = check_target_runtime(&tmp, None);
        assert_eq!(work_report.detected_ecosystem.as_deref(), Some("go"));
        assert_eq!(
            work_report.declared_runtime.as_deref(),
            Some("Go 1.24.2 (toolchain go1.24.2)")
        );
        assert_eq!(work_report.manifest_path.as_deref(), Some("go.work"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
