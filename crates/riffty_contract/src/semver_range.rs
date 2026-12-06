//! Deterministic SemVer parsing and range evaluation (`>=`, `<=`, `>`, `<`, `=`, `^`, comma-separated).

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre_release: Option<String>,
}

impl SemVer {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
        let (core, _build) = trimmed.split_once('+').unwrap_or((trimmed, ""));
        let (nums, pre) = match core.split_once('-') {
            Some((n, p)) if !p.is_empty() => (n, Some(p.to_string())),
            Some(_) => return Err(format!("empty pre-release suffix in version `{raw}`")),
            None => (core, None),
        };
        let parts: Vec<&str> = nums.split('.').collect();
        if parts.len() != 3 {
            return Err(format!("expected MAJOR.MINOR.PATCH in `{raw}`"));
        }
        let major = parts[0]
            .parse::<u64>()
            .map_err(|_| format!("invalid major version in `{raw}`"))?;
        let minor = parts[1]
            .parse::<u64>()
            .map_err(|_| format!("invalid minor version in `{raw}`"))?;
        let patch = parts[2]
            .parse::<u64>()
            .map_err(|_| format!("invalid patch version in `{raw}`"))?;
        Ok(Self {
            major,
            minor,
            patch,
            pre_release: pre,
        })
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre_release, &other.pre_release) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Evaluates a comma-separated SemVer requirement string (e.g. `>=0.4.0, <1.0.0`, `^0.4.0`, `*`).
pub fn matches_range(version: &SemVer, range: &str) -> Result<bool, String> {
    let trimmed = range.trim();
    if trimmed.is_empty() {
        return Err("empty version range".to_string());
    }
    if trimmed == "*" {
        return Ok(true);
    }
    for clause in trimmed.split(',') {
        let c = clause.trim();
        if c.is_empty() {
            continue;
        }
        let ok = if let Some(rest) = c.strip_prefix(">=") {
            let target = SemVer::parse(rest)?;
            version >= &target
        } else if let Some(rest) = c.strip_prefix("<=") {
            let target = SemVer::parse(rest)?;
            version <= &target
        } else if let Some(rest) = c.strip_prefix('>') {
            let target = SemVer::parse(rest)?;
            version > &target
        } else if let Some(rest) = c.strip_prefix('<') {
            let target = SemVer::parse(rest)?;
            version < &target
        } else if let Some(rest) = c.strip_prefix('^') {
            let target = SemVer::parse(rest)?;
            if version < &target {
                false
            } else if target.major > 0 {
                version.major == target.major
            } else if target.minor > 0 {
                version.major == 0 && version.minor == target.minor
            } else {
                version.major == 0 && version.minor == 0 && version.patch == target.patch
            }
        } else if let Some(rest) = c.strip_prefix('=') {
            let target = SemVer::parse(rest)?;
            version == &target
        } else {
            let target = SemVer::parse(c)?;
            version == &target
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_ranges() {
        let v = SemVer::parse("0.4.2").expect("valid semver");
        assert!(matches_range(&v, ">=0.4.0, <1.0.0").expect("range"));
        assert!(!matches_range(&v, ">=0.5.0").expect("range"));
        assert!(matches_range(&v, "^0.4.0").expect("range"));
        assert!(!matches_range(&v, "^0.3.0").expect("range"));
    }
}
