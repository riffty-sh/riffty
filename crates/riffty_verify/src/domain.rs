use std::fs;
use std::path::PathBuf;

use crate::model::{DomainHazardStatus, GateStatus, RealDomainReport};

/// Extract string literals from `case "LITERAL":` lines inside a Java source file.
fn extract_switch_case_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("case ") {
            if let Some(first_q) = rest.find('"') {
                let after = &rest[first_q + 1..];
                if let Some(end_q) = after.find('"') {
                    out.push(after[..end_q].to_string());
                }
            }
        }
    }
    out
}

/// Extract declared Java enum constant names from `public enum Foo { A(...), B(...); ... }`.
fn extract_java_enum_constants(src: &str) -> Vec<String> {
    let Some(enum_pos) = src.find("enum ") else {
        return Vec::new();
    };
    let after_enum = &src[enum_pos..];
    let Some(brace_pos) = after_enum.find('{') else {
        return Vec::new();
    };
    let body = &after_enum[brace_pos + 1..];
    // Enum constants terminate at the first top-level ';' (or '}').
    let mut depth = 0usize;
    let mut end_idx = body.len();
    for (idx, ch) in body.char_indices() {
        match ch {
            '(' | '{' => depth += 1,
            ')' | '}' => {
                if depth == 0 && ch == '}' {
                    end_idx = idx;
                    break;
                }
                depth = depth.saturating_sub(1);
            }
            ';' if depth == 0 => {
                end_idx = idx;
                break;
            }
            _ => {}
        }
    }

    let header = &body[..end_idx];
    let mut constants = Vec::new();
    let mut paren_depth = 0usize;
    let mut current = String::new();
    for ch in header.chars() {
        match ch {
            '(' => {
                paren_depth += 1;
                current.push(ch);
            }
            ')' => {
                paren_depth = paren_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if paren_depth == 0 => {
                if let Some(name) = parse_enum_constant_name(&current) {
                    constants.push(name);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if let Some(name) = parse_enum_constant_name(&current) {
        constants.push(name);
    }
    constants
}

fn parse_enum_constant_name(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with('@')
        {
            continue;
        }
        let ident: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !ident.is_empty() && ident.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
            return Some(ident);
        }
    }
    None
}

/// Gate 2b: Deterministic real-domain hazard check for finite domains (enums & switch tables).
///
/// For locale-sensitive case-conversion rules (`LOCALE`), checks whether:
/// - `switch (...toUpperCase())` has real `case "..."` literals containing `'I'` (proven active), or
/// - `enum` declarations using `.name()...toLowerCase()` actually have real enum constants (or
///   prefix tokens when `.split("_")[0]` is used) containing `'I'`. If 0 real enum constants
///   trigger the hazard today, deterministically classifies it as `LatentOnly`.
pub fn check_real_domain_hazard(
    target_paths: &[PathBuf],
    rule_id: Option<&str>,
) -> RealDomainReport {
    let rule_upper = rule_id.unwrap_or("").to_ascii_uppercase();
    let is_locale_rule = rule_upper.contains("LOCALE");

    if !is_locale_rule {
        return RealDomainReport {
            status: GateStatus::Skipped,
            hazard: DomainHazardStatus::NotApplicable,
            matched_literals: Vec::new(),
            inspected_literals: 0,
            detail: "Finite-domain locale enum/switch check is only applied to LOCALE rules."
                .to_string(),
        };
    }

    let mut matched = Vec::new();
    let mut inspected = 0usize;
    let mut saw_finite_enum_without_switch = false;

    for path in target_paths {
        let Ok(src) = fs::read_to_string(path) else {
            continue;
        };

        // 1. Check `switch (...toUpperCase())` case literals containing 'I'
        if src.contains(".toUpperCase()") && src.contains("switch") {
            let cases = extract_switch_case_literals(&src);
            inspected += cases.len();
            for c in cases {
                if c.contains('I') {
                    matched.push(format!("case \"{c}\""));
                }
            }
        }

        // 2. Check finite `enum` constants when `.toLowerCase()` is called on enum `.name()`
        if src.contains("enum ") && src.contains(".toLowerCase()") && src.contains(".name()") {
            let constants = extract_java_enum_constants(&src);
            if !constants.is_empty() {
                saw_finite_enum_without_switch = true;
                let uses_underscore_prefix = src.contains(".split(\"_\")[0]");
                inspected += constants.len();
                for c in constants {
                    let tested = if uses_underscore_prefix {
                        c.split('_').next().unwrap_or(&c)
                    } else {
                        c.as_str()
                    };
                    if tested.contains('I') {
                        matched.push(format!("enum {c}"));
                    }
                }
            }
        }
    }

    if !matched.is_empty() {
        RealDomainReport {
            status: GateStatus::Pass,
            hazard: DomainHazardStatus::ActiveRealDomain,
            detail: format!(
                "Verified {} real finite-domain literal(s) affected by Turkish/Azeri locale casing (out of {inspected} inspected).",
                matched.len()
            ),
            matched_literals: matched,
            inspected_literals: inspected,
        }
    } else if saw_finite_enum_without_switch && inspected > 0 {
        RealDomainReport {
            status: GateStatus::Warn,
            hazard: DomainHazardStatus::LatentOnly,
            matched_literals: Vec::new(),
            inspected_literals: inspected,
            detail: format!(
                "Inspected all {inspected} real enum constant(s); 0 currently contain ASCII 'I' in the lower-cased segment. Bug is latent-only until a future constant adds 'I'."
            ),
        }
    } else {
        RealDomainReport {
            status: GateStatus::Pass,
            hazard: DomainHazardStatus::ActiveRealDomain,
            matched_literals: Vec::new(),
            inspected_literals: inspected,
            detail: "Open string domain (e.g., env vars, user inputs, or file paths); locale hazard applies to any input containing 'i'/'I'."
                .to_string(),
        }
    }
}
