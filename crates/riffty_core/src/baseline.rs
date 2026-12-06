use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{ByteOffset, Diagnostic};

pub const BASELINE_SCHEMA_VERSION: u32 = 1;

/// A single frozen violation bucket in a `riffty` baseline file.
///
/// Fingerprinted by `(file, rule_id, line_hash)` with multiset `count` so that:
/// - Shifting lines above an existing violation does NOT break the baseline.
/// - Adding a second identical violation on a new line IS caught as new.
/// - Fixing a legacy violation reduces the active count and surfaces as stale.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub file: String,
    pub rule_id: String,
    pub rule_name: String,
    pub line_hash: String,
    pub count: usize,
}

/// Deterministic JSON baseline file for freezing legacy violations and ratcheting
/// PRs / AI-agent edits to zero *new* diagnostics across all languages and rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineFile {
    pub schema_version: u32,
    #[serde(default)]
    pub entries: Vec<BaselineEntry>,
}

impl Default for BaselineFile {
    fn default() -> Self {
        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            entries: Vec::new(),
        }
    }
}

/// Canonical lookup key for a diagnostic inside a baseline.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BaselineKey {
    pub file: String,
    pub rule_id: String,
    pub line_hash: String,
}

/// Result of filtering diagnostics against a `BaselineFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineFilterOutcome<T> {
    /// Diagnostics NOT covered by the baseline (new regressions).
    pub new_items: Vec<T>,
    /// Number of current diagnostics suppressed by the baseline.
    pub suppressed_count: usize,
    /// Number of baseline violation slots no longer present in the codebase
    /// (legacy issues that were fixed and can be ratcheted out via `--update-baseline`).
    pub stale_count: usize,
}

/// Normalizes a workspace-relative path for cross-platform baseline portability.
pub fn normalize_baseline_path(path: &str) -> String {
    let norm = path.replace('\\', "/");
    norm.trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

/// Extracts the trimmed source line containing `offset` (clamped safely to UTF-8 boundaries).
pub fn trimmed_line_at_offset(source: &str, offset: ByteOffset) -> &str {
    if source.is_empty() {
        return "";
    }
    let bytes = source.as_bytes();
    let mut pos = (offset.0 as usize).min(bytes.len());
    while pos > 0 && !source.is_char_boundary(pos) {
        pos -= 1;
    }
    let line_start = bytes[..pos]
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let line_end = bytes[pos..]
        .iter()
        .position(|&b| b == b'\n')
        .map(|rel| pos + rel)
        .unwrap_or(bytes.len());
    source[line_start..line_end].trim()
}

/// Deterministic 64-bit FNV-1a hex hash of the trimmed source line.
pub fn hash_line_content(trimmed_line: &str) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
    const FNV_PRIME: u64 = 0x00000100000001b3;
    let mut hash = FNV_OFFSET_BASIS;
    for &b in trimmed_line.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    format!("{hash:016x}")
}

/// Computes the line-shift-tolerant fingerprint key for a diagnostic.
pub fn diagnostic_fingerprint(
    relative_path: &str,
    source: &str,
    diag: &Diagnostic,
) -> (BaselineKey, String) {
    let line = trimmed_line_at_offset(source, diag.range.start);
    let key = BaselineKey {
        file: normalize_baseline_path(relative_path),
        rule_id: diag.rule_id.clone(),
        line_hash: hash_line_content(line),
    };
    (key, diag.rule_name.clone())
}

impl BaselineFile {
    /// Constructs a deterministic, sorted `BaselineFile` from `(relative_path, source, &Diagnostic)` tuples.
    pub fn from_diagnostics<'a, I>(items: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str, &'a Diagnostic)>,
    {
        let mut counts: BTreeMap<BaselineKey, (String, usize)> = BTreeMap::new();
        for (rel_path, source, diag) in items {
            let (key, rule_name) = diagnostic_fingerprint(rel_path, source, diag);
            counts
                .entry(key)
                .and_modify(|(_, c)| *c += 1)
                .or_insert((rule_name, 1));
        }

        let entries = counts
            .into_iter()
            .map(|(key, (rule_name, count))| BaselineEntry {
                file: key.file,
                rule_id: key.rule_id,
                rule_name,
                line_hash: key.line_hash,
                count,
            })
            .collect();

        Self {
            schema_version: BASELINE_SCHEMA_VERSION,
            entries,
        }
    }

    /// Total number of individual violation occurrences frozen in this baseline.
    pub fn total_violations(&self) -> usize {
        self.entries.iter().map(|e| e.count).sum()
    }

    /// Serializes the baseline to deterministic pretty-printed JSON with a trailing newline.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        let mut s = serde_json::to_string_pretty(self)?;
        s.push('\n');
        Ok(s)
    }

    /// Parses and validates a `BaselineFile` from JSON text.
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let parsed: BaselineFile =
            serde_json::from_str(raw).map_err(|e| format!("invalid baseline JSON: {e}"))?;
        if parsed.schema_version != BASELINE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported baseline schema_version {} (expected {})",
                parsed.schema_version, BASELINE_SCHEMA_VERSION
            ));
        }
        Ok(parsed)
    }

    /// Filters `items`, suppressing up to `entry.count` occurrences per `(file, rule_id, line_hash)`
    /// and returning all remaining (new) items plus suppressed & stale counts.
    pub fn filter_new<T, F>(&self, items: Vec<T>, key_fn: F) -> BaselineFilterOutcome<T>
    where
        F: Fn(&T) -> BaselineKey,
    {
        let mut budget: BTreeMap<BaselineKey, usize> = BTreeMap::new();
        for entry in &self.entries {
            let key = BaselineKey {
                file: normalize_baseline_path(&entry.file),
                rule_id: entry.rule_id.clone(),
                line_hash: entry.line_hash.clone(),
            };
            *budget.entry(key).or_insert(0) += entry.count;
        }

        let mut new_items = Vec::with_capacity(items.len());
        let mut suppressed_count = 0usize;

        for item in items {
            let key = key_fn(&item);
            if let Some(remaining) = budget.get_mut(&key)
                && *remaining > 0
            {
                *remaining -= 1;
                suppressed_count += 1;
                continue;
            }
            new_items.push(item);
        }

        let stale_count: usize = budget.values().sum();
        BaselineFilterOutcome {
            new_items,
            suppressed_count,
            stale_count,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FileId, Severity, TextRange};

    fn make_diag(rule_id: &str, start: u32, end: u32) -> Diagnostic {
        Diagnostic {
            file_id: FileId(1),
            rule_id: rule_id.to_string(),
            rule_name: "test-rule".to_string(),
            severity: Severity::Error,
            range: TextRange::new(start, end),
            message: "msg".to_string(),
            type_proof: None,
            fix: None,
        }
    }

    #[test]
    fn baseline_tolerates_line_shifts_and_catches_new_duplicates() {
        let src_v1 = "package com.acme;\nimport java.nio.file.Files;\nclass A {}\n";
        let imp_pos_v1 = src_v1.find("import ").unwrap() as u32;
        let d1 = make_diag("ARCH-IO-001", imp_pos_v1, imp_pos_v1 + 27);

        let baseline = BaselineFile::from_diagnostics([("src/A.java", src_v1, &d1)]);
        assert_eq!(baseline.entries.len(), 1);
        assert_eq!(baseline.total_violations(), 1);

        // Shift lines down by adding comments at top — existing violation must remain frozen!
        let src_v2 = "// header 1\n// header 2\npackage com.acme;\nimport java.nio.file.Files;\nclass A {}\n";
        let imp_pos_v2 = src_v2.find("import ").unwrap() as u32;
        let d2 = make_diag("ARCH-IO-001", imp_pos_v2, imp_pos_v2 + 27);

        let out = baseline.filter_new(vec![d2.clone()], |d| {
            diagnostic_fingerprint("src/A.java", src_v2, d).0
        });
        assert!(out.new_items.is_empty());
        assert_eq!(out.suppressed_count, 1);
        assert_eq!(out.stale_count, 0);

        // Add a second identical violation -> 1 frozen, 1 reported as NEW!
        let out2 = baseline.filter_new(vec![d2.clone(), d2], |d| {
            diagnostic_fingerprint("src/A.java", src_v2, d).0
        });
        assert_eq!(out2.new_items.len(), 1);
        assert_eq!(out2.suppressed_count, 1);
        assert_eq!(out2.stale_count, 0);
    }

    #[test]
    fn baseline_reports_stale_entries_when_legacy_issues_are_fixed() {
        let src = "import java.nio.file.Files;\n";
        let d1 = make_diag("ARCH-IO-001", 0, 27);
        let baseline = BaselineFile::from_diagnostics([("src/A.java", src, &d1)]);

        let out: BaselineFilterOutcome<Diagnostic> = baseline.filter_new(Vec::new(), |d| {
            diagnostic_fingerprint("src/A.java", src, d).0
        });
        assert!(out.new_items.is_empty());
        assert_eq!(out.suppressed_count, 0);
        assert_eq!(out.stale_count, 1);
    }

    #[test]
    fn baseline_json_round_trip_is_deterministic() {
        let src = "x = 1\ny = 2\n";
        let d1 = make_diag("RFT-001", 0, 5);
        let d2 = make_diag("RFT-002", 6, 11);
        let b1 = BaselineFile::from_diagnostics([("b.py", src, &d2), ("a.py", src, &d1)]);
        let json = b1.to_json_pretty().unwrap();
        let b2 = BaselineFile::from_json_str(&json).unwrap();
        assert_eq!(b1, b2);
        assert_eq!(b2.entries[0].file, "a.py");
        assert_eq!(b2.entries[1].file, "b.py");
    }
}
