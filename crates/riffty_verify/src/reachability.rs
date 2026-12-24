use std::fs;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;

use crate::model::{GateStatus, ReachabilityClass, ReachabilityReport};

/// Returns `true` if a repository-relative path belongs to tests, benchmarks, or fixtures.
pub fn is_test_or_benchmark_path(rel_path: &Path) -> bool {
    let normalized = rel_path.to_string_lossy().replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();

    for segment in [
        "/src/test/",
        "src/test/",
        "/tests/",
        "tests/",
        "/test/",
        "test/",
        "/benchmarks/",
        "benchmarks/",
        "/benchmark/",
        "benchmark/",
        "/__tests__/",
        "/fixtures/",
    ] {
        if lower.contains(segment) {
            return true;
        }
    }

    if let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) {
        let name_lower = name.to_ascii_lowercase();
        if name_lower.starts_with("test_")
            || name_lower.ends_with("test.java")
            || name_lower.ends_with("tests.java")
            || name_lower.ends_with("benchmark.java")
            || name_lower.ends_with(".test.ts")
            || name_lower.ends_with(".spec.ts")
            || name_lower.ends_with(".test.js")
            || name_lower.ends_with(".spec.js")
            || name_lower.ends_with("_test.py")
        {
            return true;
        }
    }

    false
}

fn is_supported_source_file(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some(
            "java"
                | "py"
                | "ts"
                | "tsx"
                | "js"
                | "jsx"
                | "rs"
                | "cs"
                | "go"
                | "kt"
                | "cpp"
                | "cc"
                | "cxx"
                | "hpp"
                | "hh"
                | "hxx"
        )
    )
}

/// Checks whether `haystack` contains `symbol` as a standalone identifier (word boundary).
pub fn contains_identifier(haystack: &str, symbol: &str) -> bool {
    if symbol.is_empty() {
        return false;
    }
    let bytes = haystack.as_bytes();
    let sym_bytes = symbol.as_bytes();
    let mut start = 0;

    while let Some(pos) = haystack[start..].find(symbol) {
        let abs = start + pos;
        let before_ok = abs == 0 || !is_ident_char(bytes[abs - 1]);
        let after_idx = abs + sym_bytes.len();
        let after_ok = after_idx == bytes.len() || !is_ident_char(bytes[after_idx]);
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn detect_public_visibility(target_paths: &[PathBuf], symbol: &str) -> bool {
    for path in target_paths {
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };
        for line in src.lines() {
            let trimmed = line.trim();
            if !contains_identifier(trimmed, symbol) {
                continue;
            }
            if trimmed.starts_with("public ")
                || trimmed.starts_with("export ")
                || (trimmed.starts_with("def ") && !symbol.starts_with('_'))
                || (trimmed.starts_with("async def ") && !symbol.starts_with('_'))
                || trimmed.starts_with("pub ")
            {
                return true;
            }
        }
    }
    false
}

/// Gate 1: Deterministic static reachability analysis over the repository.
pub fn check_reachability(
    repo_root: &Path,
    target_paths: &[PathBuf],
    symbol: Option<&str>,
) -> ReachabilityReport {
    let target_in_production_tree = target_paths.iter().all(|p| {
        let rel = p.strip_prefix(repo_root).unwrap_or(p);
        !is_test_or_benchmark_path(rel)
    });

    if !target_in_production_tree {
        return ReachabilityReport {
            status: GateStatus::Fail,
            classification: ReachabilityClass::TestOrDeadOnly,
            symbol: symbol.map(ToOwned::to_owned),
            target_in_production_tree: false,
            is_public_symbol: false,
            production_caller_files: Vec::new(),
            test_caller_files: Vec::new(),
            detail: "Target file resides in a test or benchmark directory, not production code."
                .to_string(),
        };
    }

    let Some(sym) = symbol.filter(|s| !s.trim().is_empty()) else {
        return ReachabilityReport {
            status: GateStatus::Warn,
            classification: ReachabilityClass::Skipped,
            symbol: None,
            target_in_production_tree: true,
            is_public_symbol: false,
            production_caller_files: Vec::new(),
            test_caller_files: Vec::new(),
            detail: "No --symbol provided; verified target file is in production tree but skipped caller graph scan.".to_string(),
        };
    };

    let canonical_targets: Vec<PathBuf> = target_paths
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| p.clone()))
        .collect();

    let is_public_symbol = detect_public_visibility(target_paths, sym);
    let mut prod_callers = Vec::new();
    let mut test_callers = Vec::new();

    // Look for call expressions `symbol(` (or `.symbol(`) across the workspace.
    let call_needle = format!("{sym}(");

    let walker = WalkBuilder::new(repo_root)
        .hidden(true)
        .git_ignore(true)
        .build();

    for entry in walker.flatten() {
        let path = entry.path();
        if !path.is_file() || !is_supported_source_file(path) {
            continue;
        }
        let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if canonical_targets.contains(&canon) {
            continue;
        }
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        if !content.contains(&call_needle) || !contains_identifier(&content, sym) {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if is_test_or_benchmark_path(Path::new(&rel)) {
            test_callers.push(rel);
        } else {
            prod_callers.push(rel);
        }
    }

    prod_callers.sort();
    test_callers.sort();

    if !prod_callers.is_empty() {
        ReachabilityReport {
            status: GateStatus::Pass,
            classification: ReachabilityClass::ProdReachable,
            symbol: Some(sym.to_string()),
            target_in_production_tree: true,
            is_public_symbol,
            detail: format!(
                "Symbol `{sym}` is referenced by {} production file(s) and {} test/benchmark file(s).",
                prod_callers.len(),
                test_callers.len()
            ),
            production_caller_files: prod_callers,
            test_caller_files: test_callers,
        }
    } else if is_public_symbol {
        ReachabilityReport {
            status: GateStatus::Warn,
            classification: ReachabilityClass::PublicApiOnly,
            symbol: Some(sym.to_string()),
            target_in_production_tree: true,
            is_public_symbol: true,
            detail: format!(
                "Symbol `{sym}` is a public API with 0 external production callers in-repo ({} test/benchmark caller(s)).",
                test_callers.len()
            ),
            production_caller_files: prod_callers,
            test_caller_files: test_callers,
        }
    } else if !test_callers.is_empty() {
        ReachabilityReport {
            status: GateStatus::Fail,
            classification: ReachabilityClass::TestOrDeadOnly,
            symbol: Some(sym.to_string()),
            target_in_production_tree: true,
            is_public_symbol: false,
            detail: format!(
                "Non-public symbol `{sym}` has 0 production callers and is only referenced by {} test/benchmark file(s).",
                test_callers.len()
            ),
            production_caller_files: prod_callers,
            test_caller_files: test_callers,
        }
    } else {
        ReachabilityReport {
            status: GateStatus::Warn,
            classification: ReachabilityClass::InternalOnly,
            symbol: Some(sym.to_string()),
            target_in_production_tree: true,
            is_public_symbol: false,
            detail: format!(
                "Symbol `{sym}` has no cross-file callers; verify whether it is invoked internally by a production entrypoint in the same file."
            ),
            production_caller_files: prod_callers,
            test_caller_files: test_callers,
        }
    }
}
