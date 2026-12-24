use std::collections::{HashMap, HashSet};

use riffty_core::{
    AnalysisView, CanonicalNode, Diagnostic, NodeKind, NodeMeta, RulePlugin, Severity, TextRange,
};

/// Returns all 10 M07 Python 0-token bug-discovery `RulePlugin`s (`RSI-P0-02`).
pub fn py_bug_hunt_rules() -> Vec<Box<dyn RulePlugin>> {
    vec![
        Box::new(PyOffByOneIndexRule),
        Box::new(PyUnreachableElifRule),
        Box::new(PyPrefixSliceRule),
        Box::new(PyPostAssignAssertRule),
        Box::new(PyLockLeakRule),
        Box::new(PyNeNotImplRule),
        Box::new(PyTySubscriptRule),
        Box::new(PyFalsyZeroOrRule),
        Box::new(PyClosurePopRule),
        Box::new(PyStdstreamNoneRule),
    ]
}

/// Returns `true` for test-suite files so bug-hunt heuristics produce 0 FPs on `tests/` / `test/`.
pub(crate) fn is_test_file(file_path: &str) -> bool {
    let normalized = file_path.replace('\\', "/");
    let parts: Vec<&str> = normalized.split('/').collect();
    if parts.iter().any(|&p| p == "tests" || p == "test") {
        return true;
    }
    if let Some(&file_name) = parts.last() {
        let lower = file_name.to_ascii_lowercase();
        if lower.starts_with("test_") || lower.ends_with("_test.py") || lower == "conftest.py" {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone)]
struct PyLine {
    /// Byte offset of start of line in the full file source.
    start: usize,
    /// Byte offset of end of line (excluding `\r`/`\n`) in the full file source.
    end: usize,
    /// Indentation width in spaces (tabs count as 4).
    indent: usize,
    /// Trimmed code with comments stripped (empty if blank, comment-only, or inside multiline string).
    code: String,
    /// Whether this line is inside a multiline triple-quoted string.
    in_multiline_str: bool,
}

fn scan_python_lines(source: &str) -> Vec<PyLine> {
    let mut lines = Vec::new();
    let mut offset = 0usize;
    let mut in_triple: Option<&'static str> = None;

    for raw_line in source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let trimmed_eol = raw_line.trim_end_matches(['\r', '\n']);
        let start = offset;
        let end = offset + trimmed_eol.len();
        offset += line_len;

        let indent = compute_indent(trimmed_eol);
        let started_in_triple = in_triple.is_some();
        let code = strip_comment_and_track_triple(trimmed_eol, &mut in_triple);

        lines.push(PyLine {
            start,
            end,
            indent,
            code: if started_in_triple {
                String::new()
            } else {
                code.trim().to_string()
            },
            in_multiline_str: started_in_triple,
        });
    }
    if source.is_empty() || !source.ends_with('\n') && offset < source.len() {
        let trimmed_eol = &source[offset..];
        let indent = compute_indent(trimmed_eol);
        let started_in_triple = in_triple.is_some();
        let code = strip_comment_and_track_triple(trimmed_eol, &mut in_triple);
        lines.push(PyLine {
            start: offset,
            end: source.len(),
            indent,
            code: if started_in_triple {
                String::new()
            } else {
                code.trim().to_string()
            },
            in_multiline_str: started_in_triple,
        });
    }
    lines
}

fn compute_indent(line: &str) -> usize {
    let mut indent = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => indent += 1,
            b'\t' => indent += 4,
            _ => break,
        }
    }
    indent
}

fn strip_comment_and_track_triple(line: &str, in_triple: &mut Option<&'static str>) -> String {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut out = String::with_capacity(line.len());
    let mut single_quote: Option<u8> = None;

    while i < bytes.len() {
        if let Some(delim) = *in_triple {
            let db = delim.as_bytes();
            if bytes[i..].starts_with(db) {
                *in_triple = None;
                i += 3;
            } else if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        if let Some(q) = single_quote {
            let ch = line[i..].chars().next().unwrap();
            out.push(ch);
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 1;
                let esc = line[i..].chars().next().unwrap();
                out.push(esc);
                i += esc.len_utf8();
                continue;
            }
            if bytes[i] == q {
                single_quote = None;
            }
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'#' {
            break;
        }

        if bytes[i..].starts_with(b"\"\"\"") {
            *in_triple = Some("\"\"\"");
            out.push_str("\"\"\"");
            i += 3;
            continue;
        }
        if bytes[i..].starts_with(b"'''") {
            *in_triple = Some("'''");
            out.push_str("'''");
            i += 3;
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            single_quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }

        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_valid_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty() && is_ident_start(bytes[0]) && bytes[1..].iter().all(|&b| is_ident_byte(b))
}

fn is_dotted_ident(s: &str) -> bool {
    !s.is_empty() && s.split('.').all(is_valid_ident)
}

fn line_range_trimmed(line: &PyLine) -> TextRange {
    let start = (line.start + line.indent).min(line.end) as u32;
    let end = line.end as u32;
    TextRange::new(start, end.max(start))
}

/// Finds the range of `needle` inside `source[line.start..line.end]`, falling back to the trimmed line.
fn find_in_line_range(source: &str, line: &PyLine, needle: &str) -> TextRange {
    let raw = &source[line.start..line.end];
    if let Some(rel) = raw.find(needle) {
        let s = (line.start + rel) as u32;
        TextRange::new(s, s + needle.len() as u32)
    } else {
        line_range_trimmed(line)
    }
}

/// Collects the indices of non-empty code lines belonging to the indented block starting after `header_idx`.
fn block_end_idx(lines: &[PyLine], header_idx: usize, header_indent: usize) -> usize {
    let mut j = header_idx + 1;
    while j < lines.len() {
        let l = &lines[j];
        if l.code.is_empty() || l.in_multiline_str {
            j += 1;
            continue;
        }
        if l.indent <= header_indent {
            break;
        }
        j += 1;
    }
    j
}

/// Joins a multi-line header starting at `start_idx` (e.g. `if (... \n ...):`) until balanced parens and `:`.
fn join_header_lines(lines: &[PyLine], start_idx: usize) -> (String, usize) {
    let mut combined = String::new();
    let mut depth = 0i32;
    let mut idx = start_idx;
    while idx < lines.len() {
        let code = lines[idx].code.trim();
        if !combined.is_empty() {
            combined.push(' ');
        }
        combined.push_str(code);
        for b in code.bytes() {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
        }
        if depth <= 0 && code.ends_with(':') {
            return (combined, idx);
        }
        idx += 1;
        if idx - start_idx > 12 {
            break;
        }
    }
    (combined, start_idx)
}

/// Returns `true` if `var` is assigned in `code` (e.g. `var = ...`, `var += ...`, `for var in ...`).
fn line_assigns_var(code: &str, var: &str) -> bool {
    let trimmed = code.trim();
    if let Some(rest) = trimmed.strip_prefix("for ")
        && let Some(in_pos) = rest.find(" in ")
    {
        let target = rest[..in_pos].trim();
        if target == var
            || target
                .split(',')
                .any(|p| p.trim().trim_matches(|c| c == '(' || c == ')') == var)
        {
            return true;
        }
    }
    // Check `var = ...` or `var += ...` (not `==`, `!=`, `<=`, `>=`)
    let bytes = trimmed.as_bytes();
    let vbytes = var.as_bytes();
    let mut pos = 0usize;
    while pos + vbytes.len() <= bytes.len() {
        if &bytes[pos..pos + vbytes.len()] == vbytes {
            let before_ok = pos == 0 || (!is_ident_byte(bytes[pos - 1]) && bytes[pos - 1] != b'.');
            let after_idx = pos + vbytes.len();
            let after_ok = after_idx == bytes.len() || !is_ident_byte(bytes[after_idx]);
            if before_ok && after_ok {
                let rest = trimmed[after_idx..].trim_start();
                if (rest.starts_with('=') && !rest.starts_with("=="))
                    || rest.starts_with("+=")
                    || rest.starts_with("-=")
                    || rest.starts_with("*=")
                    || rest.starts_with("/=")
                    || rest.starts_with("//=")
                    || rest.starts_with("%=")
                {
                    // Ensure we are on the LHS of assignment (no `(` before `pos` unless tuple)
                    let prefix = &trimmed[..pos];
                    if !prefix.contains('=') && !prefix.contains('(') {
                        return true;
                    }
                }
            }
        }
        pos += 1;
    }
    false
}

/// Checks if `haystack` contains identifier `word` on word boundaries (not preceded by `.`).
fn contains_ident(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let wbytes = word.as_bytes();
    if wbytes.is_empty() || bytes.len() < wbytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - wbytes.len() {
        if &bytes[i..i + wbytes.len()] == wbytes {
            let before_ok = i == 0 || (!is_ident_byte(bytes[i - 1]) && bytes[i - 1] != b'.');
            let after_ok =
                i + wbytes.len() == bytes.len() || !is_ident_byte(bytes[i + wbytes.len()]);
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

/// Checks if `haystack` contains `ident` on a left word boundary immediately followed by `suffix`.
fn contains_ident_followed_by(haystack: &str, ident: &str, suffix: &str) -> bool {
    let needle = format!("{ident}{suffix}");
    let bytes = haystack.as_bytes();
    let nbytes = needle.as_bytes();
    if nbytes.is_empty() || bytes.len() < nbytes.len() {
        return false;
    }
    for i in 0..=bytes.len() - nbytes.len() {
        if &bytes[i..i + nbytes.len()] == nbytes {
            let before_ok = i == 0 || (!is_ident_byte(bytes[i - 1]) && bytes[i - 1] != b'.');
            if before_ok {
                return true;
            }
        }
    }
    false
}

/// Parses a Python string literal at the start of `s`, returning `(unquoted_content, raw_len)`.
fn parse_string_literal(s: &str) -> Option<(String, usize)> {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let mut start = 0usize;
    while start < bytes.len() && matches!(bytes[start], b'r' | b'R' | b'u' | b'U' | b'b' | b'B') {
        start += 1;
    }
    if start >= bytes.len() {
        return None;
    }
    let quote = bytes[start];
    if quote != b'\'' && quote != b'"' {
        return None;
    }
    let is_raw = s[..start].contains(['r', 'R']);
    let mut i = start + 1;
    let mut content = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' && !is_raw && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'n' => content.push('\n'),
                b'r' => content.push('\r'),
                b't' => content.push('\t'),
                b'\\' => content.push('\\'),
                b'\'' => content.push('\''),
                b'"' => content.push('"'),
                b'0' | b'x' => content.push('\0'),
                other => content.push(other as char),
            }
            i += 2;
            continue;
        }
        if bytes[i] == quote {
            return Some((content, i + 1));
        }
        let ch = s[i..].chars().next()?;
        content.push(ch);
        i += ch.len_utf8();
    }
    None
}

fn find_func_line_range(lines: &[PyLine], node: &CanonicalNode<'_>) -> (usize, usize) {
    let start_byte = node.range.start.0 as usize;
    let end_byte = node.range.end.0 as usize;
    let first = lines.partition_point(|l| l.end < start_byte);
    let last = lines.partition_point(|l| l.start < end_byte);
    (first, last.min(lines.len()))
}

/// Scans `view.source()` into `PyLine`s ONCE per file and invokes `f` for every
/// `FunctionDef` / `AsyncFunctionDef` node, preventing O(F * L) re-scanning on
/// large class-heavy modules (e.g. `xarray/core/dataarray.py`).
fn eval_over_functions<F>(view: &AnalysisView<'_>, mut f: F) -> Vec<Diagnostic>
where
    F: FnMut(&CanonicalNode<'_>, &[PyLine], usize, usize, &mut Vec<Diagnostic>),
{
    if is_test_file(view.file_path) {
        return Vec::new();
    }
    let lines = scan_python_lines(view.source());
    let mut diags = Vec::new();
    for node in view.tree.iter_nodes() {
        if !matches!(
            node.kind,
            NodeKind::FunctionDef | NodeKind::AsyncFunctionDef
        ) {
            continue;
        }
        let (fn_start, fn_end) = find_func_line_range(&lines, &node);
        if fn_start < fn_end {
            f(&node, &lines, fn_start, fn_end, &mut diags);
        }
    }
    diags
}

// ============================================================================
// 1. PY-OFFBYONE-INDEX-001
// ============================================================================

/// `PY-OFFBYONE-INDEX-001`: Off-by-one slice/index on boundary comparisons.
/// Flags `if i < len_l ...: ... l[i + 1]` where `i + 1 < len_l` is never checked.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyOffByOneIndexRule;

impl RulePlugin for PyOffByOneIndexRule {
    fn id(&self) -> &'static str {
        "PY-OFFBYONE-INDEX-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        let source = view.source();
        eval_over_functions(view, |_node, lines, fn_start, fn_end, diags| {
            // Collect `len_var = len(seq)` aliases inside this function.
            let mut len_aliases: HashMap<String, String> = HashMap::new();
            for l in &lines[fn_start..fn_end] {
                if let Some((lhs, rhs)) = parse_simple_len_assign(&l.code) {
                    len_aliases.insert(lhs, rhs);
                }
            }

            let mut idx = fn_start;
            while idx < fn_end {
                let line = &lines[idx];
                if !(line.code.starts_with("if ") || line.code.starts_with("elif ")) {
                    idx += 1;
                    continue;
                }
                let header_indent = line.indent;
                let (header, header_end_idx) = join_header_lines(lines, idx);
                let cond = header
                    .trim_start_matches("elif ")
                    .trim_start_matches("if ")
                    .trim_end_matches(':')
                    .trim();

                let guards = extract_lt_len_guards(cond, &len_aliases);
                if guards.is_empty() {
                    idx = header_end_idx + 1;
                    continue;
                }

                let body_end = block_end_idx(lines, header_end_idx, header_indent).min(fn_end);
                for (idx_var, seq_var, limit_expr) in &guards {
                    // If condition itself already guards `idx + 1 < limit` or `idx + 2 < limit`, skip.
                    if cond_has_plus_guard(cond, idx_var, limit_expr) {
                        continue;
                    }

                    // Scan the direct body of this `if`/`elif`.
                    let mut guarded_until_indent: Option<usize> = None;
                    for j in (header_end_idx + 1)..body_end {
                        let bl = &lines[j];
                        if bl.code.is_empty() || bl.in_multiline_str {
                            continue;
                        }
                        if let Some(g_indent) = guarded_until_indent {
                            if bl.indent <= g_indent {
                                guarded_until_indent = None;
                            } else {
                                continue;
                            }
                        }
                        // If an inner `if`/`elif` guards `idx + 1 < limit`, skip its body.
                        if bl.code.starts_with("if ") || bl.code.starts_with("elif ") {
                            let (inner_hdr, _) = join_header_lines(lines, j);
                            if cond_has_plus_guard(&inner_hdr, idx_var, limit_expr) {
                                guarded_until_indent = Some(bl.indent);
                                continue;
                            }
                        }
                        // If `idx_var` is decremented (`i -= 1`), `i + 1` may be safe.
                        if bl.code.starts_with(&format!("{idx_var} -="))
                            || bl.code.starts_with(&format!("{idx_var}-="))
                        {
                            break;
                        }
                        if let Some(matched_sub) =
                            find_plus_one_subscript(&bl.code, seq_var, idx_var)
                        {
                            let range = find_in_line_range(source, bl, &matched_sub);
                            diags.push(Diagnostic {
                            rule_id: "PY-OFFBYONE-INDEX-001".to_string(),
                            rule_name: "off-by-one-index".to_string(),
                            severity: Severity::Error,
                            file_id: view.file_id,
                            range,
                            message: format!(
                                "Potential off-by-one IndexError: `{matched_sub}` is accessed under guard `{idx_var} < {limit_expr}` without checking `{idx_var} + 1 < {limit_expr}`."
                            ),
                            type_proof: None,
                            fix: None,
                        });
                            break;
                        }
                    }
                }
                idx = header_end_idx + 1;
            }
        })
    }
}

fn parse_simple_len_assign(code: &str) -> Option<(String, String)> {
    let eq = code.find('=')?;
    if code[eq..].starts_with("==")
        || (eq > 0
            && matches!(
                code.as_bytes()[eq - 1],
                b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/'
            ))
    {
        return None;
    }
    let lhs = code[..eq].trim();
    if !is_valid_ident(lhs) {
        return None;
    }
    let rhs = code[eq + 1..].trim();
    let inner = rhs.strip_prefix("len(")?.strip_suffix(')')?.trim();
    if is_dotted_ident(inner) {
        Some((lhs.to_string(), inner.to_string()))
    } else {
        None
    }
}

/// Extracts `(idx_var, seq_var, limit_expr)` for bare `idx < len(seq)` or `idx < len_alias`.
fn extract_lt_len_guards(
    cond: &str,
    len_aliases: &HashMap<String, String>,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let bytes = cond.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b'<' {
            continue;
        }
        if (i > 0 && bytes[i - 1] == b'<')
            || (i + 1 < bytes.len() && matches!(bytes[i + 1], b'=' | b'<'))
        {
            continue;
        }
        // Parse LHS token immediately before `<`
        let lhs_part = cond[..i].trim_end();
        let lhs_start = lhs_part
            .char_indices()
            .rfind(|&(_, c)| !c.is_ascii_alphanumeric() && c != '_')
            .map(|(p, c)| p + c.len_utf8())
            .unwrap_or(0);
        let idx_var = &lhs_part[lhs_start..];
        if !is_valid_ident(idx_var) {
            continue;
        }
        // Make sure LHS is NOT `i + 1 < ...` or `i - 1 < ...`
        let before_idx = lhs_part[..lhs_start].trim_end();
        if before_idx.ends_with('+') || before_idx.ends_with('-') {
            continue;
        }

        // Parse RHS immediately after `<`
        let rhs_part = cond[i + 1..].trim_start();
        if let Some(after_len) = rhs_part.strip_prefix("len(") {
            if let Some(close) = after_len.find(')') {
                let seq = after_len[..close].trim();
                let after_close = after_len[close + 1..].trim_start();
                // Skip `i < len(seq) - 1`
                if after_close.starts_with('-') {
                    continue;
                }
                if is_dotted_ident(seq) {
                    out.push((idx_var.to_string(), seq.to_string(), format!("len({seq})")));
                }
            }
        } else {
            let rhs_end = rhs_part
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rhs_part.len());
            let lim = &rhs_part[..rhs_end];
            let after_lim = rhs_part[rhs_end..].trim_start();
            // Skip `i < len_l - 1`
            if after_lim.starts_with('-') {
                continue;
            }
            if let Some(seq) = len_aliases.get(lim) {
                out.push((idx_var.to_string(), seq.clone(), lim.to_string()));
            }
        }
    }
    out
}

fn cond_has_plus_guard(cond: &str, idx_var: &str, limit_expr: &str) -> bool {
    let compact: String = cond.chars().filter(|c| !c.is_whitespace()).collect();
    let lim_compact: String = limit_expr.chars().filter(|c| !c.is_whitespace()).collect();
    for k in 1..=4 {
        let pat1 = format!("{idx_var}+{k}<{lim_compact}");
        let pat2 = format!("{idx_var}<{lim_compact}-{k}");
        if compact.contains(&pat1) || compact.contains(&pat2) {
            return true;
        }
    }
    false
}

fn find_plus_one_subscript(code: &str, seq_var: &str, idx_var: &str) -> Option<String> {
    let candidates = [
        format!("{seq_var}[{idx_var}+1]"),
        format!("{seq_var}[{idx_var} + 1]"),
        format!("{seq_var}[{idx_var}+ 1]"),
        format!("{seq_var}[{idx_var} +1]"),
    ];
    for cand in candidates {
        if let Some(pos) = code.find(&cand) {
            let before_ok = pos == 0 || !is_ident_byte(code.as_bytes()[pos - 1]);
            if before_ok {
                return Some(cand);
            }
        }
    }
    None
}

// ============================================================================
// 2. PY-UNREACHABLE-ELIF-001
// ============================================================================

/// `PY-UNREACHABLE-ELIF-001`: Shadowed or contradictory unreachable `elif` branch.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyUnreachableElifRule;

impl RulePlugin for PyUnreachableElifRule {
    fn id(&self) -> &'static str {
        "PY-UNREACHABLE-ELIF-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        eval_over_functions(view, |_node, lines, fn_start, fn_end, diags| {
            // Track active enclosing `if var == literal:` facts by indentation level:
            // `(indent, var, literal, mutated)`
            let mut enclosing_eqs: Vec<(usize, String, String, bool)> = Vec::new();
            // Track sibling `if`/`elif` conditions at each indent level for duplicate/subsumed detection.
            let mut sibling_chains: HashMap<usize, Vec<String>> = HashMap::new();

            let mut i = fn_start;
            while i < fn_end {
                let l = &lines[i];
                if l.code.is_empty() || l.in_multiline_str {
                    i += 1;
                    continue;
                }
                let indent = l.indent;

                // Pop enclosing facts that are no longer active at this indentation.
                enclosing_eqs.retain(|(enc_ind, _, _, _)| *enc_ind < indent);
                // Pop sibling chains deeper than current indent.
                sibling_chains.retain(|&ind, _| ind <= indent);

                if l.code.starts_with("if ") {
                    let (header, header_end) = join_header_lines(lines, i);
                    let cond = header
                        .trim_start_matches("if ")
                        .trim_end_matches(':')
                        .trim()
                        .to_string();
                    let norm = normalize_cond(&cond);
                    sibling_chains.insert(indent, vec![norm]);

                    if let Some((var, lit)) = parse_simple_var_eq_literal(&cond) {
                        enclosing_eqs.push((indent, var, lit, false));
                    }
                    i = header_end + 1;
                    continue;
                }

                if l.code.starts_with("elif ") {
                    let (header, header_end) = join_header_lines(lines, i);
                    let cond = header
                        .trim_start_matches("elif ")
                        .trim_end_matches(':')
                        .trim()
                        .to_string();
                    let norm = normalize_cond(&cond);

                    // Case A: Contradicts an active enclosing `if var == lit1:` (where `var` was not mutated).
                    let mut flagged = false;
                    if let Some((var, lit2)) = parse_simple_var_eq_literal(&cond) {
                        for (_, enc_var, enc_lit, mutated) in &enclosing_eqs {
                            if !*mutated && enc_var == &var && enc_lit != &lit2 {
                                diags.push(Diagnostic {
                                rule_id: "PY-UNREACHABLE-ELIF-001".to_string(),
                                rule_name: "unreachable-elif-branch".to_string(),
                                severity: Severity::Error,
                                file_id: view.file_id,
                                range: line_range_trimmed(l),
                                message: format!(
                                    "Unreachable `elif {cond}:`: enclosing branch already guarantees `{enc_var} == {enc_lit}` (indentation bug?)."
                                ),
                                type_proof: None,
                                fix: None,
                            });
                                flagged = true;
                                break;
                            }
                        }
                    }

                    // Case B: Duplicate or subsumed sibling `elif` in the same `if/elif` chain.
                    if !flagged
                        && let Some(prev_conds) = sibling_chains.get(&indent)
                        && prev_conds
                            .iter()
                            .any(|p| p == &norm || is_subsumed_by(&norm, p))
                    {
                        diags.push(Diagnostic {
                                rule_id: "PY-UNREACHABLE-ELIF-001".to_string(),
                                rule_name: "unreachable-elif-branch".to_string(),
                                severity: Severity::Error,
                                file_id: view.file_id,
                                range: line_range_trimmed(l),
                                message: format!(
                                    "Unreachable `elif {cond}:` is shadowed by an earlier condition in the same `if`/`elif` chain."
                                ),
                                type_proof: None,
                                fix: None,
                            });
                    }

                    sibling_chains.entry(indent).or_default().push(norm);
                    if let Some((var, lit)) = parse_simple_var_eq_literal(&cond) {
                        enclosing_eqs.push((indent, var, lit, false));
                    }
                    i = header_end + 1;
                    continue;
                }

                if l.code.starts_with("else:") || l.code.starts_with("else ") {
                    sibling_chains.remove(&indent);
                    i += 1;
                    continue;
                }

                // Regular statement: clear sibling chain at this indent and mark mutated variables.
                sibling_chains.remove(&indent);
                for (_, enc_var, _, mutated) in &mut enclosing_eqs {
                    if !*mutated && line_assigns_var(&l.code, enc_var) {
                        *mutated = true;
                    }
                }
                i += 1;
            }
        })
    }
}

fn normalize_cond(cond: &str) -> String {
    cond.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_simple_var_eq_literal(cond: &str) -> Option<(String, String)> {
    let trimmed = cond
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    // Reject compound conditions (`and` / `or`)
    if trimmed.contains(" and ") || trimmed.contains(" or ") {
        return None;
    }
    let eq_pos = trimmed.find("==")?;
    if trimmed[eq_pos + 2..].contains("==") {
        return None;
    }
    let lhs = trimmed[..eq_pos].trim();
    let rhs = trimmed[eq_pos + 2..].trim();
    if is_dotted_ident(lhs) && is_simple_literal(rhs) {
        Some((lhs.to_string(), rhs.to_string()))
    } else {
        None
    }
}

fn is_simple_literal(s: &str) -> bool {
    let s = s.trim();
    if s.is_empty() {
        return false;
    }
    if matches!(s, "True" | "False" | "None") {
        return true;
    }
    if s.parse::<i64>().is_ok() {
        return true;
    }
    if let Some((_, raw_len)) = parse_string_literal(s) {
        return raw_len == s.len();
    }
    false
}

/// Returns `true` if `later` is strictly subsumed by `earlier` (e.g. `x == 1 and y` after `x == 1`,
/// or `x == 5` after `x >= 0`).
fn is_subsumed_by(later: &str, earlier: &str) -> bool {
    if let Some(rest) = later.strip_prefix(earlier)
        && rest.trim_start().starts_with("and ")
    {
        return true;
    }
    // Numeric inequality subsumption: `x > A` or `x >= A` subsumes `x == B` when B > A / B >= A.
    if let Some((var_b, lit_b)) = parse_simple_var_eq_literal(later)
        && let Ok(b_val) = lit_b.parse::<i64>()
        && let Some((var_a, op, a_val)) = parse_simple_var_cmp_int(earlier)
        && var_a == var_b
    {
        return match op {
            ">" => b_val > a_val,
            ">=" => b_val >= a_val,
            "<" => b_val < a_val,
            "<=" => b_val <= a_val,
            _ => false,
        };
    }
    false
}

fn parse_simple_var_cmp_int(cond: &str) -> Option<(String, &'static str, i64)> {
    let trimmed = cond.trim();
    if trimmed.contains(" and ") || trimmed.contains(" or ") {
        return None;
    }
    for op in [">=", "<=", ">", "<"] {
        if let Some(pos) = trimmed.find(op) {
            let lhs = trimmed[..pos].trim();
            let rhs = trimmed[pos + op.len()..].trim();
            if is_dotted_ident(lhs)
                && let Ok(val) = rhs.parse::<i64>()
            {
                return Some((lhs.to_string(), op, val));
            }
            return None;
        }
    }
    None
}

// ============================================================================
// 3. PY-PREFIX-SLICE-001
// ============================================================================

/// `PY-PREFIX-SLICE-001`:
/// 1. Inverted slice direction inside `if s.startswith(P): s = s[:-len(P)]` or
///    `if s.endswith(P): s = s[len(P):]`.
/// 2. `s.lstrip("multi_char")` / `s.rstrip("multi_char")` where `removeprefix`/`removesuffix`
///    was intended.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyPrefixSliceRule;

impl RulePlugin for PyPrefixSliceRule {
    fn id(&self) -> &'static str {
        "PY-PREFIX-SLICE-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        if is_test_file(view.file_path) {
            return Vec::new();
        }
        let source = view.source();
        let lines = scan_python_lines(source);
        let mut diags = Vec::new();

        for i in 0..lines.len() {
            let l = &lines[i];
            if l.code.is_empty() || l.in_multiline_str {
                continue;
            }

            // Part A: `if s.startswith("P"):` followed by `s[:-N]` (or `endswith` + `s[N:]`)
            if (l.code.starts_with("if ") || l.code.starts_with("elif "))
                && let Some((var, is_starts, lit_len)) = parse_starts_or_ends_guard(&l.code)
            {
                let end = block_end_idx(&lines, i, l.indent);
                for bl in lines.iter().take(end).skip(i + 1) {
                    if bl.code.is_empty() || bl.in_multiline_str {
                        continue;
                    }
                    if is_starts {
                        let bad1 = format!("{var}[:-{lit_len}]");
                        let bad2 = format!("{var}[:- {lit_len}]");
                        if let Some(bad) = [&bad1, &bad2]
                            .into_iter()
                            .find(|p| bl.code.contains(p.as_str()))
                        {
                            let range = find_in_line_range(source, bl, bad);
                            diags.push(Diagnostic {
                                    rule_id: "PY-PREFIX-SLICE-001".to_string(),
                                    rule_name: "prefix-slice-or-strip-misuse".to_string(),
                                    severity: Severity::Error,
                                    file_id: view.file_id,
                                    range,
                                    message: format!(
                                        "Inverted prefix slice `{bad}` inside `if {var}.startswith(...)`: slicing `[:-{lit_len}]` trims the end instead of the prefix `[{lit_len}:]`."
                                    ),
                                    type_proof: None,
                                    fix: None,
                                });
                        }
                    } else {
                        let bad = format!("{var}[{lit_len}:]");
                        if bl.code.contains(&bad) {
                            let range = find_in_line_range(source, bl, &bad);
                            diags.push(Diagnostic {
                                    rule_id: "PY-PREFIX-SLICE-001".to_string(),
                                    rule_name: "prefix-slice-or-strip-misuse".to_string(),
                                    severity: Severity::Error,
                                    file_id: view.file_id,
                                    range,
                                    message: format!(
                                        "Inverted suffix slice `{bad}` inside `if {var}.endswith(...)`: slicing `[{lit_len}:]` trims the start instead of the suffix `[:-{lit_len}]`."
                                    ),
                                    type_proof: None,
                                    fix: None,
                                });
                        }
                    }
                }
            }

            // Part B: `.lstrip("multi_char")` / `.rstrip("multi_char")` on non-char-class literals
            for method in [".lstrip(", ".rstrip("] {
                if let Some(pos) = l.code.find(method) {
                    let arg_start = pos + method.len();
                    let rest = &l.code[arg_start..];
                    if let Some((content, raw_len)) = parse_string_literal(rest) {
                        let after = rest[raw_len..].trim_start();
                        if after.starts_with(')') && is_suspicious_strip_arg(&content) {
                            let call_snip = &l.code[pos..arg_start + raw_len + 1];
                            let replacement_method = if method == ".lstrip(" {
                                "removeprefix"
                            } else {
                                "removesuffix"
                            };
                            let range = find_in_line_range(source, l, call_snip);
                            diags.push(Diagnostic {
                                rule_id: "PY-PREFIX-SLICE-001".to_string(),
                                rule_name: "prefix-slice-or-strip-misuse".to_string(),
                                severity: Severity::Warning,
                                file_id: view.file_id,
                                range,
                                message: format!(
                                    "`{call_snip}` strips any individual character in the set rather than an exact prefix/suffix; consider `.{replacement_method}(...)`."
                                ),
                                type_proof: None,
                                fix: None,
                            });
                        }
                    }
                }
            }
        }

        diags
    }
}

fn parse_starts_or_ends_guard(code: &str) -> Option<(String, bool, usize)> {
    let cond = code
        .trim_start_matches("elif ")
        .trim_start_matches("if ")
        .trim_end_matches(':')
        .trim();
    if cond.starts_with("not ") {
        return None;
    }
    for (meth, is_starts) in [(".startswith(", true), (".endswith(", false)] {
        if let Some(pos) = cond.find(meth) {
            let var = cond[..pos].trim();
            if !is_dotted_ident(var) {
                continue;
            }
            let arg_rest = &cond[pos + meth.len()..];
            if let Some((lit, raw_len)) = parse_string_literal(arg_rest) {
                let after = arg_rest[raw_len..].trim_start();
                if after.starts_with(')') && !lit.is_empty() {
                    return Some((var.to_string(), is_starts, lit.chars().count()));
                }
            }
        }
    }
    None
}

fn is_suspicious_strip_arg(content: &str) -> bool {
    let char_count = content.chars().count();
    if char_count < 2 {
        return false;
    }
    // Common legitimate character sets: whitespace, newlines, quotes, digits, signs.
    if content.chars().all(|c| c.is_whitespace()) {
        return false;
    }
    if content
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
    {
        return false;
    }
    if content
        .chars()
        .all(|c| matches!(c, '"' | '\'' | ' ' | '\t' | '\r' | '\n'))
    {
        return false;
    }
    // Path prefixes like "./" or "../" or protocol prefixes like "://" or words/extensions like ".py", "http://", "prefix_".
    if content.starts_with("./") || content.starts_with("../") || content.contains("://") {
        return true;
    }
    // At least 2 distinct ASCII letters (e.g. ".py", "foo", "prefix_", "https").
    let alpha_set: HashSet<char> = content
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if alpha_set.len() >= 2 {
        // Exclude full alphabets / hex charsets (>= 10 distinct letters)
        return alpha_set.len() < 10;
    }
    false
}

// ============================================================================
// 4. PY-POST-ASSIGN-ASSERT-001
// ============================================================================

/// `PY-POST-ASSIGN-ASSERT-001`: Assertion placed after overwriting/mutating the target variable
/// with a value that contradicts the assertion (e.g. `mstridx = len(ymd) - 1; assert mstridx == -1`).
#[derive(Default, Debug, Clone, Copy)]
pub struct PyPostAssignAssertRule;

impl RulePlugin for PyPostAssignAssertRule {
    fn id(&self) -> &'static str {
        "PY-POST-ASSIGN-ASSERT-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        eval_over_functions(view, |_node, lines, fn_start, fn_end, diags| {
            for i in fn_start..fn_end {
                let l = &lines[i];
                if !l.code.starts_with("assert ") {
                    continue;
                }
                let assert_expr = l
                    .code
                    .trim_start_matches("assert ")
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim();

                // Find the immediately preceding non-empty code line at the same indentation level.
                let Some(prev_idx) = (fn_start..i)
                    .rev()
                    .find(|&k| !lines[k].code.is_empty() && !lines[k].in_multiline_str)
                else {
                    continue;
                };
                let prev = &lines[prev_idx];
                if prev.indent != l.indent {
                    continue;
                }

                let Some((lhs, rhs)) = parse_simple_assign(&prev.code) else {
                    continue;
                };

                // Check 1: `x = len(s) - 1` (with `s.append(...)` right before) or `x = len(s)` or `x = abs(...)`,
                // followed by `assert x == -1` or `assert x < 0`.
                let assert_is_neg1 = assert_expr == format!("{lhs} == -1")
                    || assert_expr == format!("{lhs} < 0")
                    || assert_expr == format!("-1 == {lhs}");
                if assert_is_neg1 {
                    let rhs_compact: String = rhs.chars().filter(|c| !c.is_whitespace()).collect();
                    let provably_non_neg = rhs_compact.starts_with("len(")
                        && rhs_compact.ends_with(')')
                        || rhs_compact.starts_with("abs(")
                        || rhs.trim().parse::<i64>().is_ok_and(|v| v >= 0);

                    let len_minus_one_after_append = if let Some(inner) = rhs_compact
                        .strip_prefix("len(")
                        .and_then(|r| r.strip_suffix(")-1"))
                    {
                        // Check if the line before `prev` appended to `inner` (so `len(inner) >= 1` -> `len(inner) - 1 >= 0`).
                        (fn_start..prev_idx)
                            .rev()
                            .find(|&k| !lines[k].code.is_empty() && !lines[k].in_multiline_str)
                            .is_some_and(|k| {
                                lines[k].indent == prev.indent
                                    && (lines[k].code.starts_with(&format!("{inner}.append("))
                                        || lines[k].code.starts_with(&format!("{inner}.insert(")))
                            })
                    } else {
                        false
                    };

                    if provably_non_neg || len_minus_one_after_append {
                        diags.push(Diagnostic {
                        rule_id: "PY-POST-ASSIGN-ASSERT-001".to_string(),
                        rule_name: "post-assign-assert".to_string(),
                        severity: Severity::Error,
                        file_id: view.file_id,
                        range: line_range_trimmed(l),
                        message: format!(
                            "Assertion `assert {assert_expr}` immediately follows `{lhs} = {rhs}` which makes the assertion impossible (was `assert` placed after overwriting `{lhs}`?)."
                        ),
                        type_proof: None,
                        fix: None,
                    });
                        continue;
                    }
                }

                // Check 2: `x = <lit1>` followed by `assert x == <lit2>` (lit1 != lit2) or `assert x is None` when lit1 != None.
                if is_simple_literal(&rhs) {
                    if let Some((a_var, a_lit)) = parse_simple_var_eq_literal(assert_expr)
                        && a_var == lhs
                        && a_lit != rhs.trim()
                    {
                        diags.push(Diagnostic {
                            rule_id: "PY-POST-ASSIGN-ASSERT-001".to_string(),
                            rule_name: "post-assign-assert".to_string(),
                            severity: Severity::Error,
                            file_id: view.file_id,
                            range: line_range_trimmed(l),
                            message: format!(
                                "Assertion `assert {assert_expr}` contradicts immediately preceding assignment `{lhs} = {rhs}`."
                            ),
                            type_proof: None,
                            fix: None,
                        });
                        continue;
                    }
                    if (assert_expr == format!("{lhs} is None") && rhs.trim() != "None")
                        || (assert_expr == format!("{lhs} is not None") && rhs.trim() == "None")
                    {
                        diags.push(Diagnostic {
                        rule_id: "PY-POST-ASSIGN-ASSERT-001".to_string(),
                        rule_name: "post-assign-assert".to_string(),
                        severity: Severity::Error,
                        file_id: view.file_id,
                        range: line_range_trimmed(l),
                        message: format!(
                            "Assertion `assert {assert_expr}` contradicts immediately preceding assignment `{lhs} = {rhs}`."
                        ),
                        type_proof: None,
                        fix: None,
                    });
                    }
                }
            }
        })
    }
}

fn parse_simple_assign(code: &str) -> Option<(String, String)> {
    let eq = code.find('=')?;
    if code[eq..].starts_with("==")
        || (eq > 0
            && matches!(
                code.as_bytes()[eq - 1],
                b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/'
            ))
    {
        return None;
    }
    let lhs = code[..eq].trim();
    if !is_dotted_ident(lhs) {
        return None;
    }
    let rhs = code[eq + 1..].trim();
    if rhs.is_empty() {
        return None;
    }
    Some((lhs.to_string(), rhs.to_string()))
}

// ============================================================================
// 5. PY-LOCK-LEAK-001
// ============================================================================

/// `PY-LOCK-LEAK-001`: `.acquire()` without `with` context manager or `try/finally: .release()`.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyLockLeakRule;

impl RulePlugin for PyLockLeakRule {
    fn id(&self) -> &'static str {
        "PY-LOCK-LEAK-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        eval_over_functions(view, |node, lines, fn_start, fn_end, diags| {
            // Skip `__enter__` / `__aenter__` methods implementing context managers.
            if let Some(NodeMeta::Function(fmeta)) = view.node_meta(node.id)
                && matches!(fmeta.name.as_str(), "__enter__" | "__aenter__" | "acquire")
            {
                return;
            }

            // Collect local aliases: `acquire = self._lock.acquire`, `release = self._lock.release`
            let mut acquire_aliases: HashSet<String> = HashSet::new();
            let mut release_aliases: HashSet<String> = HashSet::new();
            for l in &lines[fn_start..fn_end] {
                if let Some((lhs, rhs)) = parse_simple_assign(&l.code) {
                    if rhs.ends_with(".acquire") {
                        acquire_aliases.insert(lhs);
                    } else if rhs.ends_with(".release") {
                        release_aliases.insert(lhs);
                    }
                }
            }

            for i in fn_start..fn_end {
                let l = &lines[i];
                if l.code.is_empty() || l.in_multiline_str {
                    continue;
                }
                if l.code.starts_with("def ")
                    || l.code.starts_with("async def ")
                    || l.code.starts_with("with ")
                {
                    continue;
                }

                let is_direct_acquire =
                    l.code.contains(".acquire(") && !l.code.starts_with("return ");
                let is_alias_acquire = acquire_aliases
                    .iter()
                    .any(|a| l.code.starts_with(&format!("{a}(")));
                if !is_direct_acquire && !is_alias_acquire {
                    continue;
                }

                // Look ahead in the enclosing block (starting from `i + 1`).
                // If the next statement is `try:` whose matching `finally:` calls release, it's safe!
                let next_non_empty = (i + 1..fn_end)
                    .find(|&k| !lines[k].code.is_empty() && !lines[k].in_multiline_str);

                let check_indent = if l.code.starts_with("if ") && l.code.ends_with(':') {
                    // `if lock.acquire(...):` -> check the body of this `if`
                    next_non_empty
                        .map(|k| lines[k].indent)
                        .unwrap_or(l.indent + 4)
                } else {
                    l.indent
                };

                if let Some(nk) = next_non_empty
                    && lines[nk].indent == check_indent
                    && lines[nk].code == "try:"
                    && try_has_finally_release(lines, nk, fn_end, &release_aliases)
                {
                    continue;
                }

                // Check if there is an early exit (`break`, `return`, `yield`, `raise`, `continue`)
                // or exception-prone code before a `release()` without `try...finally`.
                let mut has_early_exit = false;
                let mut found_finally_release = false;
                for k in (i + 1)..fn_end {
                    let kl = &lines[k];
                    if kl.code.is_empty() || kl.in_multiline_str {
                        continue;
                    }
                    if kl.indent < check_indent {
                        break;
                    }
                    if kl.indent == check_indent && kl.code == "finally:" {
                        let fin_end = block_end_idx(lines, k, kl.indent).min(fn_end);
                        if (k + 1..fin_end)
                            .any(|m| line_calls_release(&lines[m].code, &release_aliases))
                        {
                            found_finally_release = true;
                            break;
                        }
                    }
                    if line_calls_release(&kl.code, &release_aliases) && kl.indent == check_indent {
                        break;
                    }
                    if is_early_exit_stmt(&kl.code) {
                        has_early_exit = true;
                    }
                }

                if !found_finally_release && has_early_exit {
                    diags.push(Diagnostic {
                    rule_id: "PY-LOCK-LEAK-001".to_string(),
                    rule_name: "lock-acquire-without-finally".to_string(),
                    severity: Severity::Error,
                    file_id: view.file_id,
                    range: line_range_trimmed(l),
                    message: "Lock `.acquire()` is followed by an early exit (`break`/`return`/`yield`/`raise`) without a `with` statement or `try...finally: .release()`, risking a deadlock.".to_string(),
                    type_proof: None,
                    fix: None,
                });
                }
            }
        })
    }
}

fn line_calls_release(code: &str, release_aliases: &HashSet<String>) -> bool {
    if code.contains(".release(") {
        return true;
    }
    release_aliases
        .iter()
        .any(|a| code.starts_with(&format!("{a}(")) || code.contains(&format!(" {a}(")))
}

fn try_has_finally_release(
    lines: &[PyLine],
    try_idx: usize,
    fn_end: usize,
    release_aliases: &HashSet<String>,
) -> bool {
    let try_indent = lines[try_idx].indent;
    let mut k = try_idx + 1;
    while k < fn_end {
        let l = &lines[k];
        if l.code.is_empty() || l.in_multiline_str {
            k += 1;
            continue;
        }
        if l.indent < try_indent {
            break;
        }
        if l.indent == try_indent {
            if l.code == "finally:" {
                let fin_end = block_end_idx(lines, k, try_indent).min(fn_end);
                return (k + 1..fin_end)
                    .any(|m| line_calls_release(&lines[m].code, release_aliases));
            }
            if !l.code.starts_with("except") && !l.code.starts_with("else:") {
                break;
            }
        }
        k += 1;
    }
    false
}

fn is_early_exit_stmt(code: &str) -> bool {
    code == "break"
        || code == "continue"
        || code == "return"
        || code.starts_with("return ")
        || code == "yield"
        || code.starts_with("yield ")
        || code == "raise"
        || code.starts_with("raise ")
}

// ============================================================================
// 6. PY-NE-NOTIMPL-001
// ============================================================================

/// `PY-NE-NOTIMPL-001`:
/// - `def __ne__(self, other): return not self.__eq__(other)` (swallows `NotImplemented` as `False`).
/// - `def __eq__(self, other): if not isinstance(other, ...): return False` (should return `NotImplemented`).
#[derive(Default, Debug, Clone, Copy)]
pub struct PyNeNotImplRule;

impl RulePlugin for PyNeNotImplRule {
    fn id(&self) -> &'static str {
        "PY-NE-NOTIMPL-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::FunctionDef];
        TARGETS
    }

    fn evaluate(&self, node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        if is_test_file(view.file_path) {
            return Vec::new();
        }
        let Some(NodeMeta::Function(fmeta)) = view.node_meta(node.id) else {
            return Vec::new();
        };
        if fmeta.name != "__ne__" && fmeta.name != "__eq__" {
            return Vec::new();
        }

        let source = view.source();
        let lines = scan_python_lines(source);
        let (fn_start, fn_end) = find_func_line_range(&lines, node);
        if fn_start >= fn_end {
            return Vec::new();
        }

        let mut diags = Vec::new();

        if fmeta.name == "__ne__" {
            for l in &lines[fn_start + 1..fn_end] {
                if l.code.starts_with("return ")
                    && l.code.contains("not ")
                    && l.code.contains(".__eq__(")
                {
                    diags.push(Diagnostic {
                        rule_id: "PY-NE-NOTIMPL-001".to_string(),
                        rule_name: "eq-ne-notimplemented".to_string(),
                        severity: Severity::Error,
                        file_id: view.file_id,
                        range: line_range_trimmed(l),
                        message: "`__ne__` returns `not self.__eq__(other)`: when `__eq__` returns `NotImplemented`, `not NotImplemented` evaluates to `False` instead of `NotImplemented`. Use `return not (self == other)` or check `is NotImplemented`.".to_string(),
                        type_proof: None,
                        fix: None,
                    });
                }
            }
        } else if fmeta.name == "__eq__" {
            // Flag `if not isinstance(other, ...): return False`
            for i in (fn_start + 1)..fn_end {
                let l = &lines[i];
                if l.code.starts_with("if not isinstance(") && l.code.ends_with(':') {
                    let body_end = block_end_idx(&lines, i, l.indent).min(fn_end);
                    let body_lines: Vec<&PyLine> = lines[i + 1..body_end]
                        .iter()
                        .filter(|bl| !bl.code.is_empty() && !bl.in_multiline_str)
                        .collect();
                    if body_lines.len() == 1 && body_lines[0].code == "return False" {
                        diags.push(Diagnostic {
                            rule_id: "PY-NE-NOTIMPL-001".to_string(),
                            rule_name: "eq-ne-notimplemented".to_string(),
                            severity: Severity::Warning,
                            file_id: view.file_id,
                            range: line_range_trimmed(body_lines[0]),
                            message: "`__eq__` returns `False` for an unknown type instead of `NotImplemented`, preventing reflected equality checks.".to_string(),
                            type_proof: None,
                            fix: None,
                        });
                    }
                }
            }
        }

        diags
    }
}

// ============================================================================
// 7. PY-TY-SUBSCRIPT-001
// ============================================================================

/// `PY-TY-SUBSCRIPT-001`:
/// 1. Subscripting a `for x in seq:` loop variable `x[...]` inside the `else:` clause when `x`
///    was used as an object (attribute access `x.attr`) in the loop body (e.g. `dateutil/tz/tz.py:1040`).
/// 2. Subscripting the nullable result of `re.match(...)`, `re.search(...)`, or `dict.get(...)`
///    without a `None` guard.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyTySubscriptRule;

impl RulePlugin for PyTySubscriptRule {
    fn id(&self) -> &'static str {
        "PY-TY-SUBSCRIPT-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        let source = view.source();
        eval_over_functions(view, |_node, lines, fn_start, fn_end, diags| {
            // Part A: `for var in iterable: ... else: ... var[...]`
            for i in fn_start..fn_end {
                let l = &lines[i];
                if !l.code.starts_with("for ") || !l.code.ends_with(':') {
                    continue;
                }
                let Some(in_pos) = l.code.find(" in ") else {
                    continue;
                };
                let loop_var = l.code[4..in_pos].trim();
                if !is_valid_ident(loop_var) {
                    continue;
                }
                let for_indent = l.indent;
                let body_end = block_end_idx(lines, i, for_indent).min(fn_end);
                if body_end >= fn_end
                    || lines[body_end].indent != for_indent
                    || lines[body_end].code != "else:"
                {
                    continue;
                }
                let else_end = block_end_idx(lines, body_end, for_indent).min(fn_end);

                // Check if loop body accesses `loop_var.<attr>` and never subscripts `loop_var[`.
                let attr_pat = format!("{loop_var}.");
                let sub_pat = format!("{loop_var}[");
                let used_as_obj = (i + 1..body_end).any(|k| lines[k].code.contains(&attr_pat));
                let subscripted_in_body =
                    (i + 1..body_end).any(|k| lines[k].code.contains(&sub_pat));

                if used_as_obj && !subscripted_in_body {
                    for el in lines.iter().take(else_end).skip(body_end + 1) {
                        if el.code.is_empty() || el.in_multiline_str {
                            continue;
                        }
                        if let Some(pos) = el.code.find(&sub_pat) {
                            let before_ok = pos == 0 || !is_ident_byte(el.code.as_bytes()[pos - 1]);
                            if before_ok {
                                let range = find_in_line_range(source, el, &sub_pat);
                                diags.push(Diagnostic {
                                rule_id: "PY-TY-SUBSCRIPT-001".to_string(),
                                rule_name: "nullable-or-loop-var-subscript".to_string(),
                                severity: Severity::Error,
                                file_id: view.file_id,
                                range,
                                message: format!(
                                    "Subscripting loop variable `{loop_var}[...]` in `for ... else:` clause: `{loop_var}` is an element (and may be unbound if the iterable is empty), not the collection."
                                ),
                                type_proof: None,
                                fix: None,
                            });
                            }
                        }
                    }
                }
            }

            // Part B: Direct subscript of `re.match(...)[...]` / `re.search(...)[...]`
            // or `m = re.match(...)` / `v = d.get(k)` followed by `m[...]` without None guard.
            let mut nullable_vars: HashMap<String, (usize, String)> = HashMap::new();
            for l in lines.iter().take(fn_end).skip(fn_start) {
                if l.code.is_empty() || l.in_multiline_str {
                    continue;
                }
                // Remove nullable vars from deeper scopes that have ended.
                nullable_vars.retain(|_, (ind, _)| *ind <= l.indent);

                // Direct inline subscript: `re.match(...)[` or `re.search(...)[`
                for pat in ["re.match(", "re.search("] {
                    if let Some(pos) = l.code.find(pat)
                        && let Some(close_rel) = find_matching_paren(&l.code[pos + pat.len() - 1..])
                    {
                        let after = &l.code[pos + pat.len() - 1 + close_rel + 1..];
                        if after.starts_with('[') {
                            let snip = &l.code[pos..pos + pat.len() - 1 + close_rel + 2];
                            let range = find_in_line_range(source, l, snip);
                            diags.push(Diagnostic {
                                rule_id: "PY-TY-SUBSCRIPT-001".to_string(),
                                rule_name: "nullable-or-loop-var-subscript".to_string(),
                                severity: Severity::Error,
                                file_id: view.file_id,
                                range,
                                message: format!(
                                    "Subscripting `{pat}...)` directly without checking for `None`."
                                ),
                                type_proof: None,
                                fix: None,
                            });
                        }
                    }
                }

                // If this line guards a tracked nullable var (`if m:`, `if m is None:`, `if m is not None:`, `assert m`), clear it.
                let guarded_vars: Vec<String> = nullable_vars
                    .keys()
                    .filter(|v| is_none_guard_for(&l.code, v))
                    .cloned()
                    .collect();
                for gv in guarded_vars {
                    nullable_vars.remove(&gv);
                }

                // Check if any tracked nullable var is subscripted unguarded on this line.
                let mut flagged_vars = Vec::new();
                for (var, (_, origin)) in &nullable_vars {
                    let sub_pat = format!("{var}[");
                    if let Some(pos) = l.code.find(&sub_pat) {
                        let before_ok = pos == 0
                            || (!is_ident_byte(l.code.as_bytes()[pos - 1])
                                && l.code.as_bytes()[pos - 1] != b'.');
                        if before_ok && !is_none_guard_for(&l.code, var) {
                            let range = find_in_line_range(source, l, &sub_pat);
                            diags.push(Diagnostic {
                            rule_id: "PY-TY-SUBSCRIPT-001".to_string(),
                            rule_name: "nullable-or-loop-var-subscript".to_string(),
                            severity: Severity::Error,
                            file_id: view.file_id,
                            range,
                            message: format!(
                                "Subscripting nullable `{var}[...]` (assigned from `{origin}`) without a `None` guard."
                            ),
                            type_proof: None,
                            fix: None,
                        });
                            flagged_vars.push(var.clone());
                        }
                    }
                }
                for fv in flagged_vars {
                    nullable_vars.remove(&fv);
                }

                // Track new nullable assignments `m = re.match(...)`, `m = re.search(...)`, `v = d.get(k)` (1-arg `.get`).
                if let Some((lhs, rhs)) = parse_simple_assign(&l.code)
                    && is_valid_ident(&lhs)
                {
                    if rhs.starts_with("re.match(") || rhs.starts_with("re.search(") {
                        nullable_vars.insert(
                            lhs,
                            (l.indent, rhs.split('(').next().unwrap_or("re").to_string()),
                        );
                    } else if is_single_arg_dict_get(&rhs) {
                        nullable_vars.insert(lhs, (l.indent, "dict.get".to_string()));
                    } else {
                        nullable_vars.remove(&lhs);
                    }
                }
            }
        })
    }
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 0i32;
    let mut in_quote: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => in_quote = Some(b),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_single_arg_dict_get(rhs: &str) -> bool {
    let Some(pos) = rhs.find(".get(") else {
        return false;
    };
    let recv = rhs[..pos].trim();
    if !is_dotted_ident(recv) {
        return false;
    }
    let after = &rhs[pos + 4..];
    let Some(close) = find_matching_paren(after) else {
        return false;
    };
    if close + 1 != after.len() {
        return false;
    }
    let inner = &after[1..close];
    // Must be a single argument (no top-level comma -> default is None)
    !inner.is_empty() && !inner.contains(',')
}

fn is_none_guard_for(code: &str, var: &str) -> bool {
    if !contains_ident(code, var) {
        return false;
    }
    code.starts_with("if ")
        || code.starts_with("elif ")
        || code.starts_with("assert ")
        || code.contains(&format!("{var} is not None"))
        || code.contains(&format!("{var} is None"))
        || code.contains(&format!("if {var} "))
        || code.contains(&format!("if {var}:"))
        || code.contains(&format!("not {var}"))
}

// ============================================================================
// 8. PY-FALSY-ZERO-OR-001
// ============================================================================

/// `PY-FALSY-ZERO-OR-001`: `val or <non_zero_default>` where `val` is a numeric boundary/index/
/// stop/count/offset/limit variable that can legitimately be `0`, collapsing `0` to the default.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyFalsyZeroOrRule;

impl RulePlugin for PyFalsyZeroOrRule {
    fn id(&self) -> &'static str {
        "PY-FALSY-ZERO-OR-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        if is_test_file(view.file_path) {
            return Vec::new();
        }
        let source = view.source();
        let lines = scan_python_lines(source);
        let mut diags = Vec::new();

        for l in &lines {
            if l.code.is_empty() || l.in_multiline_str {
                continue;
            }
            if l.code.starts_with("if ")
                || l.code.starts_with("elif ")
                || l.code.starts_with("while ")
            {
                continue;
            }
            // Scan all occurrences of ` or ` in this line.
            let mut search_from = 0usize;
            while let Some(rel) = l.code[search_from..].find(" or ") {
                let pos = search_from + rel;
                search_from = pos + 4;

                let lhs_full = l.code[..pos].trim_end();
                let rhs_full = l.code[pos + 4..].trim_start();

                // Skip divisors like `x / (self.length or 1)` where `0` would cause ZeroDivisionError.
                if lhs_full.contains("/ (")
                    || lhs_full.contains("/(")
                    || lhs_full.contains("/ float(")
                {
                    continue;
                }

                // Extract LHS dotted identifier immediately before ` or `.
                let lhs_start = lhs_full
                    .char_indices()
                    .rfind(|&(_, c)| !c.is_ascii_alphanumeric() && c != '_' && c != '.')
                    .map(|(p, c)| p + c.len_utf8())
                    .unwrap_or(0);
                let lhs_expr = &lhs_full[lhs_start..];
                if !is_dotted_ident(lhs_expr) {
                    continue;
                }

                // Extract RHS token immediately after ` or `.
                let rhs_end = rhs_full
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '.' && c != '-')
                    .unwrap_or(rhs_full.len());
                let rhs_expr = &rhs_full[..rhs_end];

                if is_zero_capable_numeric_name(lhs_expr) && is_nonzero_numeric_default(rhs_expr) {
                    let snippet = format!("{lhs_expr} or {rhs_expr}");
                    let range = find_in_line_range(source, l, &snippet);
                    diags.push(Diagnostic {
                        rule_id: "PY-FALSY-ZERO-OR-001".to_string(),
                        rule_name: "falsy-zero-or-default".to_string(),
                        severity: Severity::Warning,
                        file_id: view.file_id,
                        range,
                        message: format!(
                            "`{snippet}` collapses a legitimate `0` value of `{lhs_expr}` to `{rhs_expr}`; use `{rhs_expr} if {lhs_expr} is None else {lhs_expr}`."
                        ),
                        type_proof: None,
                        fix: None,
                    });
                }
            }
        }

        diags
    }
}

fn is_zero_capable_numeric_name(expr: &str) -> bool {
    let last = expr.rsplit('.').next().unwrap_or(expr).to_ascii_lowercase();
    matches!(
        last.as_str(),
        "stop"
            | "start"
            | "index"
            | "idx"
            | "offset"
            | "count"
            | "limit"
            | "timeout"
            | "min_val"
            | "max_val"
            | "min_value"
            | "max_value"
            | "exit_code"
            | "returncode"
            | "status_code"
            | "port"
    )
}

fn is_nonzero_numeric_default(rhs: &str) -> bool {
    if rhs == "sys.maxsize" || rhs == "math.inf" {
        return true;
    }
    if let Ok(v) = rhs.parse::<i64>() {
        return v != 0;
    }
    if let Ok(v) = rhs.parse::<f64>() {
        return v != 0.0 && v.is_finite();
    }
    false
}

// ============================================================================
// 9. PY-CLOSURE-POP-001
// ============================================================================

/// `PY-CLOSURE-POP-001`: Mutating/popping a `**kwargs`/`**attrs` dict captured from an enclosing
/// function inside a nested closure (e.g. reusable decorator factory in `click/decorators.py`),
/// or popping from a shared dict inside a loop where it is unpacked.
#[derive(Default, Debug, Clone, Copy)]
pub struct PyClosurePopRule;

impl RulePlugin for PyClosurePopRule {
    fn id(&self) -> &'static str {
        "PY-CLOSURE-POP-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        let source = view.source();
        eval_over_functions(view, |_node, lines, fn_start, fn_end, diags| {
            // Parse outer function's `**kwargs` parameter name(s).
            let (outer_hdr, outer_hdr_end) = join_header_lines(lines, fn_start);
            let Some(kwargs_name) = extract_varkwargs_name(&outer_hdr) else {
                return;
            };

            // Find nested `def ...:` inside this function and check if they mutate `kwargs_name.pop(...)`.
            let mut i = outer_hdr_end + 1;
            while i < fn_end {
                let l = &lines[i];
                if l.code.starts_with("def ") || l.code.starts_with("async def ") {
                    let inner_indent = l.indent;
                    let (inner_hdr, inner_hdr_end) = join_header_lines(lines, i);
                    let inner_end = block_end_idx(lines, inner_hdr_end, inner_indent).min(fn_end);

                    // Only if inner function does NOT shadow `kwargs_name` as its own parameter.
                    if !inner_hdr_defines_param(&inner_hdr, &kwargs_name) {
                        let pop_pat = format!("{kwargs_name}.pop(");
                        let del_pat = format!("del {kwargs_name}[");
                        for il in lines.iter().take(inner_end).skip(inner_hdr_end + 1) {
                            if il.code.is_empty() || il.in_multiline_str {
                                continue;
                            }
                            // If inner function rebinds `kwargs_name = ...`, stop flagging.
                            if line_assigns_var(&il.code, &kwargs_name) {
                                break;
                            }
                            let matched_pat =
                                if contains_ident_followed_by(&il.code, &kwargs_name, ".pop(") {
                                    Some(pop_pat.as_str())
                                } else if il.code.contains(&del_pat) {
                                    Some(del_pat.as_str())
                                } else {
                                    None
                                };
                            if let Some(pat) = matched_pat {
                                let range = find_in_line_range(source, il, pat);
                                diags.push(Diagnostic {
                                rule_id: "PY-CLOSURE-POP-001".to_string(),
                                rule_name: "closure-mutates-captured-dict".to_string(),
                                severity: Severity::Error,
                                file_id: view.file_id,
                                range,
                                message: format!(
                                    "Nested closure mutates captured `**{kwargs_name}` via `{pat}...)`: calling the returned closure/decorator more than once will lose keys. Copy `{kwargs_name}.copy()` first."
                                ),
                                type_proof: None,
                                fix: None,
                            });
                            }
                        }
                    }
                    i = inner_end;
                    continue;
                }
                i += 1;
            }
        })
    }
}

fn extract_varkwargs_name(header: &str) -> Option<String> {
    let open = header.find('(')?;
    let close = header.rfind(')')?;
    if open >= close {
        return None;
    }
    let params = &header[open + 1..close];
    for part in params.split(',') {
        let p = part.trim();
        if let Some(rest) = p.strip_prefix("**") {
            let name = rest.split([':', '=']).next().unwrap_or("").trim();
            if is_valid_ident(name) {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn inner_hdr_defines_param(header: &str, name: &str) -> bool {
    let Some(open) = header.find('(') else {
        return false;
    };
    let Some(close) = header.rfind(')') else {
        return false;
    };
    if open >= close {
        return false;
    }
    header[open + 1..close].split(',').any(|part| {
        let p = part.trim().trim_start_matches('*');
        let pname = p.split([':', '=']).next().unwrap_or("").trim();
        pname == name
    })
}

// ============================================================================
// 10. PY-STDSTREAM-NONE-001
// ============================================================================

/// `PY-STDSTREAM-NONE-001`: Calling `.write()` / `.flush()` on `sys.stdout` or `sys.stderr`
/// without guarding against `None` (e.g. `pythonw` / detached GUI processes).
#[derive(Default, Debug, Clone, Copy)]
pub struct PyStdstreamNoneRule;

impl RulePlugin for PyStdstreamNoneRule {
    fn id(&self) -> &'static str {
        "PY-STDSTREAM-NONE-001"
    }

    fn target_node_kinds(&self) -> &[NodeKind] {
        const TARGETS: &[NodeKind] = &[NodeKind::Module];
        TARGETS
    }

    fn evaluate(&self, _node: &CanonicalNode<'_>, view: &AnalysisView<'_>) -> Vec<Diagnostic> {
        let source = view.source();
        eval_over_functions(view, |node, lines, fn_start, fn_end, diags| {
            let fn_indent = lines[fn_start].indent;

            // Check if an enclosing function assigns `sys.stdout = <non-None>` / `sys.stderr = <non-None>`
            // (e.g. Click's `CliRunner.isolation` sets `sys.stdout = _NamedTextIOWrapper(...)` before
            // defining inner helper closures).
            let mut enclosing_rebound: HashSet<&'static str> = HashSet::new();
            let mut cur_parent = node.parent;
            while let Some(pid) = cur_parent {
                if let Some(pnode) = view.node(pid) {
                    if matches!(
                        pnode.kind,
                        NodeKind::FunctionDef | NodeKind::AsyncFunctionDef
                    ) {
                        let (ps, pe) = find_func_line_range(lines, &pnode);
                        for pl in &lines[ps..pe.min(fn_start)] {
                            for stream in ["sys.stdout", "sys.stderr"] {
                                if let Some((lhs, rhs)) = parse_simple_assign(&pl.code)
                                    && lhs == stream
                                    && rhs.trim() != "None"
                                {
                                    enclosing_rebound.insert(stream);
                                }
                            }
                        }
                    }
                    cur_parent = pnode.parent;
                } else {
                    break;
                }
            }

            for stream in ["sys.stdout", "sys.stderr"] {
                if enclosing_rebound.contains(stream) {
                    continue;
                }
                let mut guarded = false;
                let mut in_try_indent: Option<usize> = None;
                let mut in_redirect_with_indent: Option<usize> = None;
                let mut skip_nested_def_indent: Option<usize> = None;

                for l in lines.iter().take(fn_end).skip(fn_start + 1) {
                    if l.code.is_empty() || l.in_multiline_str {
                        continue;
                    }
                    if let Some(nd_indent) = skip_nested_def_indent {
                        if l.indent > nd_indent {
                            continue;
                        } else {
                            skip_nested_def_indent = None;
                        }
                    }
                    if (l.code.starts_with("def ") || l.code.starts_with("async def "))
                        && l.indent > fn_indent
                    {
                        skip_nested_def_indent = Some(l.indent);
                        continue;
                    }

                    if let Some(ti) = in_try_indent
                        && l.indent <= ti
                    {
                        in_try_indent = None;
                    }
                    if let Some(wi) = in_redirect_with_indent
                        && l.indent <= wi
                    {
                        in_redirect_with_indent = None;
                    }
                    if l.code == "try:" {
                        in_try_indent = Some(l.indent);
                    }
                    if l.code.starts_with("with ")
                        && (l.code.contains("isolation(")
                            || (stream == "sys.stdout" && l.code.contains("redirect_stdout("))
                            || (stream == "sys.stderr" && l.code.contains("redirect_stderr(")))
                    {
                        in_redirect_with_indent = Some(l.indent);
                    }

                    // Rebinding `sys.stdout = <non-None>` guarantees it is not None afterwards.
                    if let Some((lhs, rhs)) = parse_simple_assign(&l.code)
                        && lhs == stream
                        && rhs.trim() != "None"
                    {
                        guarded = true;
                    }

                    // Check if this line guards `stream` (e.g. `if sys.stdout is not None:`, `if sys.stdout:`, `if not isatty(sys.stdout):`).
                    if (l.code.starts_with("if ")
                        || l.code.starts_with("elif ")
                        || l.code.starts_with("assert "))
                        && l.code.contains(stream)
                    {
                        guarded = true;
                    }

                    if guarded || in_try_indent.is_some() || in_redirect_with_indent.is_some() {
                        continue;
                    }

                    for method in [".flush(", ".write(", ".writelines("] {
                        let pat = format!("{stream}{method}");
                        if l.code.contains(&pat) {
                            let range = find_in_line_range(source, l, &pat);
                            diags.push(Diagnostic {
                            rule_id: "PY-STDSTREAM-NONE-001".to_string(),
                            rule_name: "stdstream-none-guard".to_string(),
                            severity: Severity::Error,
                            file_id: view.file_id,
                            range,
                            message: format!(
                                "Unchecked `{pat}...)`: `{stream}` can be `None` in pythonw/detached environments; guard with `if {stream} is not None:`."
                            ),
                            type_proof: None,
                            fix: None,
                        });
                        }
                    }
                }
            }
        })
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use riffty_adapter_ruff_ast::{RuffAstAdapter, RuffImportAdapter};
    use riffty_adapter_ty::NullTypeOracle;
    use riffty_core::{FileId, WorkspaceFile};
    use riffty_pipeline::{PipelineConfig, RifftyEngine};

    use super::*;

    fn run_py_bug_hunt(src: &str, path: &str) -> Vec<Diagnostic> {
        let parser = RuffAstAdapter;
        let oracle = NullTypeOracle;
        let import_mgr = RuffImportAdapter;
        let engine = RifftyEngine {
            parser: &parser,
            oracle: &oracle,
            import_manager: &import_mgr,
            pattern_matcher: None,
            rules: py_bug_hunt_rules(),
        };
        let res = engine
            .run_workspace(
                &[WorkspaceFile {
                    file_id: FileId(1),
                    path: PathBuf::from(path),
                    relative_path: path.to_string(),
                    source: src.to_string(),
                }],
                PipelineConfig::default(),
                None,
            )
            .expect("pipeline ok");
        res.into_iter()
            .next()
            .map(|r| r.remaining_diagnostics)
            .unwrap_or_default()
    }

    #[test]
    fn py_offbyone_index_001_positive_and_negative() {
        let buggy = concat!(
            "def parse(l, i):\n",
            "    len_l = len(l)\n",
            "    if i < len_l and l[i] == ':':\n",
            "        return l[i+1]\n",
            "    return None\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/parser.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-OFFBYONE-INDEX-001"),
            "expected PY-OFFBYONE-INDEX-001, got {diags:?}"
        );

        let clean = concat!(
            "def parse(l, i):\n",
            "    len_l = len(l)\n",
            "    if i + 1 < len_l and l[i] == ':':\n",
            "        return l[i+1]\n",
            "    return None\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/parser.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-OFFBYONE-INDEX-001"),
            "expected 0 PY-OFFBYONE-INDEX-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_unreachable_elif_001_positive_and_negative() {
        let buggy = concat!(
            "def f(idx, value):\n",
            "    if idx == 1:\n",
            "        if value % 1:\n",
            "            return 1\n",
            "        elif idx == 2:\n",
            "            return 2\n",
            "    return 0\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/parser.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-UNREACHABLE-ELIF-001"),
            "expected PY-UNREACHABLE-ELIF-001, got {diags:?}"
        );

        let clean = concat!(
            "def f(idx, value):\n",
            "    if idx == 1:\n",
            "        if value % 1:\n",
            "            return 1\n",
            "    elif idx == 2:\n",
            "        return 2\n",
            "    return 0\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/parser.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-UNREACHABLE-ELIF-001"),
            "expected 0 PY-UNREACHABLE-ELIF-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_prefix_slice_001_positive_and_negative() {
        let buggy = concat!(
            "def normalize(name, path):\n",
            "    if name.startswith(':'):\n",
            "        name = name[:-1]\n",
            "    return path.lstrip('prefix_')\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/tz.py");
        let count = diags
            .iter()
            .filter(|d| d.rule_id == "PY-PREFIX-SLICE-001")
            .count();
        assert_eq!(count, 2, "expected 2 PY-PREFIX-SLICE-001, got {diags:?}");

        let clean = concat!(
            "def normalize(name, line):\n",
            "    if name.startswith(':'):\n",
            "        name = name[1:]\n",
            "    return line.rstrip('\\r\\n')\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/tz.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-PREFIX-SLICE-001"),
            "expected 0 PY-PREFIX-SLICE-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_post_assign_assert_001_positive_and_negative() {
        let buggy = concat!(
            "def f(ymd, value):\n",
            "    ymd.append(value)\n",
            "    mstridx = len(ymd)-1\n",
            "    assert mstridx == -1\n",
            "    return mstridx\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/parser.py");
        assert!(
            diags
                .iter()
                .any(|d| d.rule_id == "PY-POST-ASSIGN-ASSERT-001"),
            "expected PY-POST-ASSIGN-ASSERT-001, got {diags:?}"
        );

        let clean = concat!(
            "def f(ymd, value, mstridx):\n",
            "    ymd.append(value)\n",
            "    assert mstridx == -1\n",
            "    mstridx = len(ymd)-1\n",
            "    return mstridx\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/parser.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-POST-ASSIGN-ASSERT-001"),
            "expected 0 PY-POST-ASSIGN-ASSERT-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_lock_leak_001_positive_and_negative() {
        let buggy = concat!(
            "def iter_cache(self):\n",
            "    acquire = self._lock.acquire\n",
            "    release = self._lock.release\n",
            "    while True:\n",
            "        acquire()\n",
            "        if self._done:\n",
            "            break\n",
            "        release()\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/rrule.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-LOCK-LEAK-001"),
            "expected PY-LOCK-LEAK-001, got {diags:?}"
        );

        let clean = concat!(
            "def iter_cache(self):\n",
            "    acquire = self._lock.acquire\n",
            "    release = self._lock.release\n",
            "    while True:\n",
            "        acquire()\n",
            "        try:\n",
            "            if self._done:\n",
            "                break\n",
            "        finally:\n",
            "            release()\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/rrule.py");
        assert!(
            !diags_clean.iter().any(|d| d.rule_id == "PY-LOCK-LEAK-001"),
            "expected 0 PY-LOCK-LEAK-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_ne_notimpl_001_positive_and_negative() {
        let buggy = concat!(
            "class Delta:\n",
            "    def __ne__(self, other):\n",
            "        return not self.__eq__(other)\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/relativedelta.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-NE-NOTIMPL-001"),
            "expected PY-NE-NOTIMPL-001, got {diags:?}"
        );

        let clean = concat!(
            "class Delta:\n",
            "    def __ne__(self, other):\n",
            "        return not (self == other)\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/relativedelta.py");
        assert!(
            !diags_clean.iter().any(|d| d.rule_id == "PY-NE-NOTIMPL-001"),
            "expected 0 PY-NE-NOTIMPL-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_ty_subscript_001_positive_and_negative() {
        let buggy = concat!(
            "def find_comp(self):\n",
            "    for comp in self._comps:\n",
            "        if not comp.isdst:\n",
            "            return comp\n",
            "    else:\n",
            "        return comp[0]\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/tz.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-TY-SUBSCRIPT-001"),
            "expected PY-TY-SUBSCRIPT-001, got {diags:?}"
        );

        let buggy_re = concat!(
            "import re\n",
            "def grab(s):\n",
            "    m = re.match(r'(\\d+)', s)\n",
            "    return m[1]\n",
        );
        let diags_re = run_py_bug_hunt(buggy_re, "pkg/parse.py");
        assert!(
            diags_re.iter().any(|d| d.rule_id == "PY-TY-SUBSCRIPT-001"),
            "expected PY-TY-SUBSCRIPT-001 on unguarded re.match, got {diags_re:?}"
        );

        let clean_re = concat!(
            "import re\n",
            "def grab(s):\n",
            "    m = re.match(r'(\\d+)', s)\n",
            "    if m is not None:\n",
            "        return m[1]\n",
            "    return None\n",
        );
        let diags_clean = run_py_bug_hunt(clean_re, "pkg/parse.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-TY-SUBSCRIPT-001"),
            "expected 0 PY-TY-SUBSCRIPT-001 on guarded re.match, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_falsy_zero_or_001_positive_and_negative() {
        let buggy = concat!(
            "import sys\n",
            "def slice_items(item):\n",
            "    return item.stop or sys.maxsize\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/rrule.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-FALSY-ZERO-OR-001"),
            "expected PY-FALSY-ZERO-OR-001, got {diags:?}"
        );

        let clean = concat!(
            "import sys\n",
            "def slice_items(item):\n",
            "    stop = sys.maxsize if item.stop is None else item.stop\n",
            "    start = item.start or 0\n",
            "    return (start, stop)\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/rrule.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-FALSY-ZERO-OR-001"),
            "expected 0 PY-FALSY-ZERO-OR-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_closure_pop_001_positive_and_negative() {
        let buggy = concat!(
            "def argument(*param_decls, **attrs):\n",
            "    def decorator(f):\n",
            "        cls = attrs.pop('cls', object)\n",
            "        return cls(f, **attrs)\n",
            "    return decorator\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/decorators.py");
        assert!(
            diags.iter().any(|d| d.rule_id == "PY-CLOSURE-POP-001"),
            "expected PY-CLOSURE-POP-001, got {diags:?}"
        );

        let clean = concat!(
            "def option(*param_decls, **attrs):\n",
            "    def decorator(f):\n",
            "        option_attrs = attrs.copy()\n",
            "        cls = option_attrs.pop('cls', object)\n",
            "        return cls(f, **option_attrs)\n",
            "    return decorator\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/decorators.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-CLOSURE-POP-001"),
            "expected 0 PY-CLOSURE-POP-001 on clean code, got {diags_clean:?}"
        );
    }

    #[test]
    fn py_stdstream_none_001_positive_and_negative() {
        let buggy = concat!(
            "import os, sys\n",
            "def _fast_exit(code):\n",
            "    sys.stdout.flush()\n",
            "    sys.stderr.flush()\n",
            "    os._exit(code)\n",
        );
        let diags = run_py_bug_hunt(buggy, "pkg/core.py");
        let count = diags
            .iter()
            .filter(|d| d.rule_id == "PY-STDSTREAM-NONE-001")
            .count();
        assert_eq!(count, 2, "expected 2 PY-STDSTREAM-NONE-001, got {diags:?}");

        let clean = concat!(
            "import os, sys\n",
            "def _fast_exit(code):\n",
            "    if sys.stdout is not None:\n",
            "        sys.stdout.flush()\n",
            "    if sys.stderr is not None:\n",
            "        sys.stderr.flush()\n",
            "    os._exit(code)\n",
        );
        let diags_clean = run_py_bug_hunt(clean, "pkg/core.py");
        assert!(
            !diags_clean
                .iter()
                .any(|d| d.rule_id == "PY-STDSTREAM-NONE-001"),
            "expected 0 PY-STDSTREAM-NONE-001 on guarded code, got {diags_clean:?}"
        );

        let redirected = concat!(
            "import sys\n",
            "from contextlib import redirect_stdout\n",
            "def invoke(self, buf):\n",
            "    with self.isolation() as out:\n",
            "        sys.stdout.write('ok')\n",
            "        sys.stdout.flush()\n",
            "    with redirect_stdout(buf):\n",
            "        sys.stdout.write('ok')\n",
        );
        let diags_redir = run_py_bug_hunt(redirected, "pkg/runner.py");
        assert!(
            !diags_redir
                .iter()
                .any(|d| d.rule_id == "PY-STDSTREAM-NONE-001"),
            "expected 0 PY-STDSTREAM-NONE-001 inside isolation/redirect_stdout, got {diags_redir:?}"
        );
    }

    #[test]
    fn test_files_produce_zero_false_positives() {
        let buggy_everything = concat!(
            "import sys\n",
            "def _fast_exit():\n",
            "    sys.stdout.flush()\n",
            "def argument(**attrs):\n",
            "    def dec(f):\n",
            "        attrs.pop('cls', None)\n",
            "        return f\n",
            "    return dec\n",
        );
        for test_path in [
            "tests/test_core.py",
            "dateutil/test/test_parser.py",
            "pkg/foo_test.py",
            "tests/conftest.py",
        ] {
            let diags = run_py_bug_hunt(buggy_everything, test_path);
            assert!(
                diags.is_empty(),
                "expected 0 diagnostics on test file `{test_path}`, got {diags:?}"
            );
        }
    }

    #[test]
    fn multibyte_utf8_before_or_and_lt_never_panics() {
        let src = concat!(
            "def render(msg: str, count: int) -> str:\n",
            "    # em-dash — and Portuguese accents é ç ã and emoji 🚀 before ` or ` and `<`\n",
            "    label = 'Status — ok' or 'fallback'\n",
            "    note = 'Atenção: não' or 1\n",
            "    if 'α' < msg and count < len(msg):\n",
            "        return label\n",
            "    return str(note)\n",
        );
        let _ = run_py_bug_hunt(src, "src/unicode_safe.py");
    }
}
