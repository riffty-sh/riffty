use std::collections::BTreeSet;
use std::path::Path;

use riffty_core::architecture::{ArchitectureConfig, DependencyEdge, evaluate_architecture};
use riffty_core::{Diagnostic, FileId, Language, TextRange, WorkspaceFile};

/// Extracts uniform cross-language `DependencyEdge`s from workspace files and evaluates
/// `[architecture]` (`forbid`, `layers`, `forbid_cycles`).
///
/// Any extra semantic edges (for example, resolved `javac` `Trees` edges from `riffty-java`)
/// can be supplied via `extra_edges`; files already represented in `extra_edges` will not be
/// double-extracted by the syntactic fallback.
pub fn evaluate_workspace_architecture(
    config: &ArchitectureConfig,
    files: &[WorkspaceFile],
    extra_edges: &[DependencyEdge],
) -> Vec<Diagnostic> {
    if config.is_empty() {
        return Vec::new();
    }

    let covered_files: BTreeSet<FileId> = extra_edges.iter().map(|e| e.file_id).collect();
    let mut all_edges: Vec<DependencyEdge> = extra_edges.to_vec();

    for wf in files {
        if covered_files.contains(&wf.file_id) {
            continue;
        }
        let Some(ext) = wf.path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        let Some(lang) = Language::from_extension(ext) else {
            continue;
        };
        match lang {
            Language::Python => extract_python_edges(wf, &mut all_edges),
            Language::JsTs => extract_jsts_edges(wf, &mut all_edges),
            Language::Java => extract_java_fallback_edges(wf, &mut all_edges),
            Language::Rust => extract_rust_edges(wf, &mut all_edges),
            Language::Go => extract_go_edges(wf, &mut all_edges),
            Language::CSharp => extract_csharp_edges(wf, &mut all_edges),
            Language::Zig => extract_zig_edges(wf, &mut all_edges),
            Language::Cpp => extract_cpp_edges(wf, &mut all_edges),
        }
    }

    evaluate_architecture(config, &all_edges)
}

fn python_module_from_rel_path(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let stripped = norm
        .strip_suffix("/__init__.py")
        .or_else(|| norm.strip_suffix(".py"))
        .or_else(|| norm.strip_suffix(".pyi"))
        .unwrap_or(&norm);
    stripped.replace('/', ".")
}

fn resolve_python_relative_import(from_module: &str, dots: usize, rest: &str) -> String {
    let parts: Vec<&str> = from_module.split('.').collect();
    // 1 dot = current package (drop leaf module), 2 dots = parent package, etc.
    let drop = dots.min(parts.len());
    let base = &parts[..parts.len().saturating_sub(drop)];
    let mut out: Vec<&str> = base.to_vec();
    if !rest.is_empty() {
        out.extend(rest.split('.').filter(|s| !s.is_empty()));
    }
    out.join(".")
}

fn extract_python_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let from_module = python_module_from_rel_path(&wf.relative_path);
    let mut offset = 0usize;
    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let trimmed = raw_line.trim_start();
        let indent = raw_line.len() - trimmed.len();
        let code = trimmed.split('#').next().unwrap_or("").trim_end();
        let line_start = (offset + indent) as u32;
        let line_end = (offset + indent + code.len()) as u32;

        if let Some(rest) = code.strip_prefix("import ") {
            for item in rest.split(',') {
                let target = item.split_whitespace().next().unwrap_or("").trim();
                if !target.is_empty() {
                    out.push(DependencyEdge {
                        file_id: wf.file_id,
                        language: Language::Python,
                        from_module: from_module.clone(),
                        to_target: target.to_string(),
                        edge_kind: "import".to_string(),
                        range: TextRange::new(line_start, line_end),
                    });
                }
            }
        } else if let Some(rest) = code.strip_prefix("from ")
            && let Some((mod_part, _)) = rest.split_once(" import ")
        {
            let mod_trimmed = mod_part.trim();
            let dots = mod_trimmed.bytes().take_while(|&b| b == b'.').count();
            let target = if dots > 0 {
                resolve_python_relative_import(&from_module, dots, &mod_trimmed[dots..])
            } else {
                mod_trimmed.to_string()
            };
            if !target.is_empty() {
                out.push(DependencyEdge {
                    file_id: wf.file_id,
                    language: Language::Python,
                    from_module: from_module.clone(),
                    to_target: target,
                    edge_kind: "import".to_string(),
                    range: TextRange::new(line_start, line_end),
                });
            }
        }

        offset += line_len;
    }
}

fn normalize_jsts_module(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    for ext in [
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.jsx",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
    ] {
        if let Some(stripped) = norm.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    norm
}

fn resolve_jsts_specifier(from_rel: &str, spec: &str) -> String {
    if spec.starts_with("./") || spec.starts_with("../") {
        let parent = Path::new(from_rel)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let joined = parent.join(spec);
        let mut stack: Vec<String> = Vec::new();
        for comp in joined.components() {
            match comp {
                std::path::Component::Normal(s) => stack.push(s.to_string_lossy().to_string()),
                std::path::Component::ParentDir => {
                    stack.pop();
                }
                _ => {}
            }
        }
        return normalize_jsts_module(&stack.join("/"));
    }
    spec.to_string()
}

fn extract_quoted_specifier(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'\'' || b == b'"' {
            let quote = b;
            if let Some(end_rel) = bytes[idx + 1..].iter().position(|&c| c == quote) {
                return Some(&s[idx + 1..idx + 1 + end_rel]);
            }
        }
    }
    None
}

fn extract_jsts_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let from_module = normalize_jsts_module(&wf.relative_path);
    let rel_norm = wf
        .relative_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    let mut offset = 0usize;

    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let trimmed = raw_line.trim_start();
        let indent = raw_line.len() - trimmed.len();
        let code = trimmed.trim_end_matches(['\r', '\n']);
        let line_start = (offset + indent) as u32;
        let line_end = (offset + indent + code.len()) as u32;

        if code.starts_with("import ") || code.starts_with("export ") {
            let spec_opt = if let Some((_, after_from)) = code.split_once(" from ") {
                extract_quoted_specifier(after_from)
            } else if code.starts_with("import ") {
                extract_quoted_specifier(code)
            } else {
                None
            };
            if let Some(spec) = spec_opt {
                let target = resolve_jsts_specifier(&rel_norm, spec);
                let kind = if code.starts_with("export ") {
                    "export-from"
                } else {
                    "import"
                };
                out.push(DependencyEdge {
                    file_id: wf.file_id,
                    language: Language::JsTs,
                    from_module: from_module.clone(),
                    to_target: target,
                    edge_kind: kind.to_string(),
                    range: TextRange::new(line_start, line_end),
                });
            }
        } else if let Some(req_idx) = code.find("require(")
            && let Some(spec) = extract_quoted_specifier(&code[req_idx + 8..])
        {
            let target = resolve_jsts_specifier(&rel_norm, spec);
            out.push(DependencyEdge {
                file_id: wf.file_id,
                language: Language::JsTs,
                from_module: from_module.clone(),
                to_target: target,
                edge_kind: "require".to_string(),
                range: TextRange::new(line_start, line_end),
            });
        }

        offset += line_len;
    }
}

fn extract_java_fallback_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let mut pkg = String::new();
    let mut offset = 0usize;
    let mut in_block_comment = false;
    let mut edges: Vec<(String, &'static str, TextRange)> = Vec::new();

    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let trimmed = raw_line.trim_start();
        let indent = raw_line.len() - trimmed.len();
        let code = trimmed.split("//").next().unwrap_or("").trim();
        let line_start = (offset + indent) as u32;
        let line_end = (offset + indent + code.len()) as u32;

        if !in_block_comment
            && let Some(rest) = code.strip_prefix("package ")
            && let Some(p) = rest.strip_suffix(';')
        {
            pkg = p.trim().to_string();
        } else if !in_block_comment
            && let Some(rest) = code.strip_prefix("import ")
            && let Some(imp) = rest.strip_suffix(';')
        {
            let cleaned = imp
                .trim()
                .strip_prefix("static ")
                .unwrap_or(imp.trim())
                .trim();
            if !cleaned.is_empty() {
                edges.push((
                    cleaned.to_string(),
                    "import",
                    TextRange::new(line_start, line_end),
                ));
            }
        } else {
            extract_java_fqn_refs_in_line(raw_line, offset, &mut in_block_comment, &mut edges);
        }
        offset += line_len;
    }

    for (target, kind, range) in edges {
        out.push(DependencyEdge {
            file_id: wf.file_id,
            language: Language::Java,
            from_module: pkg.clone(),
            to_target: target,
            edge_kind: kind.to_string(),
            range,
        });
    }
}

fn rust_module_from_rel_path(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let stripped = norm
        .strip_suffix("/mod.rs")
        .or_else(|| norm.strip_suffix("/lib.rs"))
        .or_else(|| norm.strip_suffix("/main.rs"))
        .or_else(|| norm.strip_suffix(".rs"))
        .unwrap_or(&norm);
    stripped.replace('/', "::")
}

/// Extracts Rust `use ...;` and `extern crate ...;` dependency edges for `[rust.architecture]`.
fn extract_rust_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let from_module = rust_module_from_rel_path(&wf.relative_path);
    let mut offset = 0usize;
    let mut in_block_comment = false;

    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let leading = line.len() - trimmed.len();

        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("//") {
            offset += line_len;
            continue;
        }

        let after_vis = trimmed
            .strip_prefix("pub(crate) ")
            .or_else(|| trimmed.strip_prefix("pub(super) "))
            .or_else(|| trimmed.strip_prefix("pub "))
            .unwrap_or(trimmed);

        if let Some(rest) = after_vis.strip_prefix("use ") {
            let target_raw = rest
                .split([';', '{'])
                .next()
                .unwrap_or("")
                .trim()
                .trim_end_matches("::")
                .split(" as ")
                .next()
                .unwrap_or("")
                .trim();
            if !target_raw.is_empty() {
                let start = (offset + leading) as u32;
                let end = (offset + line.len()) as u32;
                out.push(DependencyEdge {
                    file_id: wf.file_id,
                    language: Language::Rust,
                    from_module: from_module.clone(),
                    to_target: target_raw.to_string(),
                    edge_kind: "use".to_string(),
                    range: TextRange::new(start, end),
                });
            }
        }
        offset += line_len;
    }
}

fn go_module_from_rel_path(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    match norm.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.to_string(),
        _ => norm.strip_suffix(".go").unwrap_or(&norm).to_string(),
    }
}

fn extract_go_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let from_module = go_module_from_rel_path(&wf.relative_path);
    let mut offset = 0usize;
    let mut in_block_comment = false;
    let mut in_import_block = false;

    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let leading = line.len() - line.trim_start().len();
        let trimmed = line.trim();

        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("//") || trimmed.is_empty() {
            offset += line_len;
            continue;
        }

        let code = trimmed.split("//").next().unwrap_or("").trim();

        if in_import_block {
            if code.starts_with(')') {
                in_import_block = false;
                offset += line_len;
                continue;
            }
            if let Some(pkg) = extract_go_quoted_import(code) {
                let start = (offset + leading) as u32;
                let end = (offset + line.len()) as u32;
                out.push(DependencyEdge {
                    file_id: wf.file_id,
                    language: Language::Go,
                    from_module: from_module.clone(),
                    to_target: pkg,
                    edge_kind: "import".to_string(),
                    range: TextRange::new(start, end),
                });
            }
            offset += line_len;
            continue;
        }

        if let Some(rest) = code.strip_prefix("import ") {
            let rest = rest.trim();
            if rest.starts_with('(') {
                if !rest.contains(')') {
                    in_import_block = true;
                } else if let Some(pkg) = extract_go_quoted_import(rest) {
                    let start = (offset + leading) as u32;
                    let end = (offset + line.len()) as u32;
                    out.push(DependencyEdge {
                        file_id: wf.file_id,
                        language: Language::Go,
                        from_module: from_module.clone(),
                        to_target: pkg,
                        edge_kind: "import".to_string(),
                        range: TextRange::new(start, end),
                    });
                }
            } else if let Some(pkg) = extract_go_quoted_import(rest) {
                let start = (offset + leading) as u32;
                let end = (offset + line.len()) as u32;
                out.push(DependencyEdge {
                    file_id: wf.file_id,
                    language: Language::Go,
                    from_module: from_module.clone(),
                    to_target: pkg,
                    edge_kind: "import".to_string(),
                    range: TextRange::new(start, end),
                });
            }
        } else if code == "import(" {
            in_import_block = true;
        }

        offset += line_len;
    }
}

fn extract_go_quoted_import(spec: &str) -> Option<String> {
    let start = spec.find('"')?;
    let rest = &spec[start + 1..];
    let end = rest.find('"')?;
    let pkg = rest[..end].trim();
    if pkg.is_empty() {
        None
    } else {
        Some(pkg.to_string())
    }
}

fn zig_module_from_rel_path(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let stripped = norm
        .strip_suffix(".zig")
        .or_else(|| norm.strip_suffix(".zon"))
        .unwrap_or(&norm);
    stripped.replace('/', ".")
}

fn extract_zig_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let from_module = zig_module_from_rel_path(&wf.relative_path);
    let mut offset = 0usize;

    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let leading = line.len() - trimmed.len();

        if trimmed.starts_with("//") || trimmed.starts_with("\\\\") || trimmed.is_empty() {
            offset += line_len;
            continue;
        }
        let code = trimmed.split("//").next().unwrap_or("");
        let mut cursor = 0usize;
        while let Some(pos) = code[cursor..].find("@import(") {
            let after_open = cursor + pos + "@import(".len();
            let rest = code[after_open..].trim_start();
            if let Some(after_quote) = rest.strip_prefix('"')
                && let Some(end_quote) = after_quote.find('"')
            {
                let target_raw = after_quote[..end_quote].trim();
                if !target_raw.is_empty() {
                    let target = target_raw
                        .trim_start_matches("./")
                        .strip_suffix(".zig")
                        .unwrap_or(target_raw)
                        .replace('/', ".");
                    let start = (offset + leading + cursor + pos) as u32;
                    let end = (offset + line.len()) as u32;
                    out.push(DependencyEdge {
                        file_id: wf.file_id,
                        language: Language::Zig,
                        from_module: from_module.clone(),
                        to_target: target,
                        edge_kind: "import".to_string(),
                        range: TextRange::new(start, end),
                    });
                }
            }
            cursor = after_open;
        }

        offset += line_len;
    }
}

/// Fast single-pass linear scanner extracting fully-qualified Java type references
/// (e.g. `java.nio.file.Files` in `java.nio.file.Files.readString(...)` or `new com.acme.infra.DbClient()`)
/// while skipping string/char literals and `//` or `/* */` comments.
fn extract_java_fqn_refs_in_line(
    line: &str,
    line_offset: usize,
    in_block_comment: &mut bool,
    out: &mut Vec<(String, &'static str, TextRange)>,
) {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_char = false;

    while i < len {
        let b = bytes[i];
        if *in_block_comment {
            if b == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if in_char {
            if b == b'\\' && i + 1 < len {
                i += 2;
                continue;
            }
            if b == b'\'' {
                in_char = false;
            }
            i += 1;
            continue;
        }

        if b == b'/' && i + 1 < len {
            if bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i + 1] == b'*' {
                *in_block_comment = true;
                i += 2;
                continue;
            }
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_char = true;
            i += 1;
            continue;
        }

        // Potential FQN starts with a lowercase ASCII package segment preceded by a non-identifier char.
        if b.is_ascii_lowercase()
            && (i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'$'
                    || bytes[i - 1] == b'.'))
        {
            let start = i;
            let mut cursor = i;
            let mut pkg_segments = 0usize;
            let mut type_end: Option<usize> = None;

            loop {
                let seg_start = cursor;
                while cursor < len
                    && (bytes[cursor].is_ascii_alphanumeric()
                        || bytes[cursor] == b'_'
                        || bytes[cursor] == b'$')
                {
                    cursor += 1;
                }
                if cursor == seg_start {
                    break;
                }
                let seg_first = bytes[seg_start];
                if seg_first.is_ascii_uppercase() {
                    if pkg_segments >= 2 {
                        type_end = Some(cursor);
                    }
                    break;
                }
                if seg_first.is_ascii_lowercase() {
                    pkg_segments += 1;
                } else {
                    break;
                }
                if cursor < len && bytes[cursor] == b'.' {
                    cursor += 1;
                } else {
                    break;
                }
            }

            if let Some(end) = type_end {
                let fqn = &line[start..end];
                out.push((
                    fqn.to_string(),
                    "fqn-ref",
                    TextRange::new((line_offset + start) as u32, (line_offset + end) as u32),
                ));
                i = end;
                continue;
            }
            i = cursor.max(start + 1);
            continue;
        }

        i += 1;
    }
}

fn csharp_module_from_rel_path(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let stripped = norm.strip_suffix(".cs").unwrap_or(&norm);
    stripped.replace('/', ".")
}

fn extract_csharp_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let mut from_module = csharp_module_from_rel_path(&wf.relative_path);
    let mut in_block_comment = false;
    for raw_line in wf.source.split_inclusive('\n') {
        let trimmed = raw_line.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("namespace ") {
            let ns = rest
                .split([';', '{', ' '])
                .next()
                .unwrap_or("")
                .trim();
            if !ns.is_empty() {
                from_module = ns.to_string();
                break;
            }
        }
    }

    let mut offset = 0usize;
    in_block_comment = false;
    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let leading = line.len() - trimmed.len();

        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("//") {
            offset += line_len;
            continue;
        }

        let after_global = trimmed.strip_prefix("global ").unwrap_or(trimmed);
        if let Some(rest) = after_global.strip_prefix("using ") {
            let rest = rest.trim_start();
            // Skip `using var x = ...;` and `using (var x = ...)` resource statements.
            if rest.starts_with("var ") || rest.starts_with('(') {
                offset += line_len;
                continue;
            }
            let rest = rest.strip_prefix("static ").unwrap_or(rest).trim_start();
            let target_part = if let Some((_, rhs)) = rest.split_once('=') {
                rhs.trim()
            } else {
                rest
            };
            let target = target_part
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if !target.is_empty()
                && target
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
            {
                let start = (offset + leading) as u32;
                let end = (offset + line.len()) as u32;
                out.push(DependencyEdge {
                    file_id: wf.file_id,
                    language: Language::CSharp,
                    from_module: from_module.clone(),
                    to_target: target.to_string(),
                    edge_kind: "using".to_string(),
                    range: TextRange::new(start, end),
                });
            }
        }
        offset += line_len;
    }
}

fn cpp_module_from_rel_path(rel_path: &str) -> String {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .to_string();
    let trimmed = norm
        .strip_suffix(".cpp")
        .or_else(|| norm.strip_suffix(".cc"))
        .or_else(|| norm.strip_suffix(".cxx"))
        .or_else(|| norm.strip_suffix(".hpp"))
        .or_else(|| norm.strip_suffix(".hh"))
        .or_else(|| norm.strip_suffix(".hxx"))
        .unwrap_or(&norm);
    trimmed.replace('/', ".")
}

fn extract_cpp_edges(wf: &WorkspaceFile, out: &mut Vec<DependencyEdge>) {
    let from_module = cpp_module_from_rel_path(&wf.relative_path);
    let mut offset = 0usize;
    let mut in_block_comment = false;

    for raw_line in wf.source.split_inclusive('\n') {
        let line_len = raw_line.len();
        let line = raw_line.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim_start();
        let leading = line.len() - trimmed.len();

        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("/*") {
            if !trimmed.contains("*/") {
                in_block_comment = true;
            }
            offset += line_len;
            continue;
        }
        if trimmed.starts_with("//") {
            offset += line_len;
            continue;
        }

        if let Some(after_hash) = trimmed.strip_prefix('#') {
            let after_hash = after_hash.trim_start();
            if let Some(rest) = after_hash.strip_prefix("include") {
                let rest = rest.trim_start();
                let target_raw = if let Some(inner) = rest.strip_prefix('<') {
                    inner.split('>').next()
                } else if let Some(inner) = rest.strip_prefix('"') {
                    inner.split('"').next()
                } else {
                    None
                };
                if let Some(header) = target_raw {
                    let clean = header.trim().replace('\\', "/");
                    if !clean.is_empty() {
                        let normalized = clean
                            .trim_start_matches("./")
                            .trim_start_matches("../")
                            .replace('/', ".");
                        let start = (offset + leading) as u32;
                        let end = (offset + line.len()) as u32;
                        out.push(DependencyEdge {
                            file_id: wf.file_id,
                            language: Language::Cpp,
                            from_module: from_module.clone(),
                            to_target: normalized,
                            edge_kind: "include".to_string(),
                            range: TextRange::new(start, end),
                        });
                    }
                }
            }
        }
        offset += line_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use riffty_core::architecture::{ArchForbidRule, ArchLayer};
    use std::path::PathBuf;

    fn wf(id: u32, rel: &str, src: &str) -> WorkspaceFile {
        WorkspaceFile {
            file_id: FileId(id),
            path: PathBuf::from(rel),
            relative_path: rel.to_string(),
            source: src.to_string(),
        }
    }

    #[test]
    fn enforces_python_and_jsts_layers_and_cycles() {
        let cfg = ArchitectureConfig {
            forbid: vec![ArchForbidRule {
                id: "PY-NO-LEGACY".to_string(),
                from: "app.**".to_string(),
                target: vec!["legacy_sdk.**".to_string()],
                message: Some("Do not use deprecated legacy_sdk".to_string()),
            }],
            layers: vec![
                ArchLayer {
                    name: "domain".to_string(),
                    matches: vec!["app.domain.**".to_string(), "src/domain/**".to_string()],
                    may_access: vec![],
                },
                ArchLayer {
                    name: "infra".to_string(),
                    matches: vec!["app.infra.**".to_string(), "src/infra/**".to_string()],
                    may_access: vec!["domain".to_string()],
                },
            ],
            forbid_cycles: true,
            cycle_slice_depth: None,
        };

        let files = vec![
            wf(
                1,
                "app/domain/order.py",
                "import legacy_sdk.client\nfrom app.infra.db import save\n",
            ),
            wf(2, "app/infra/db.py", "from app.domain.order import Order\n"),
            wf(
                3,
                "src/domain/user.ts",
                "import { repo } from '../infra/repo';\n",
            ),
            wf(
                4,
                "src/infra/repo.ts",
                "import type { User } from '../domain/user';\n",
            ),
        ];

        let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
        let ids: Vec<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
        assert!(ids.contains(&"PY-NO-LEGACY"), "got: {diags:#?}");
        assert!(
            ids.iter().filter(|&&id| id == "ARCH-LAYER-DOMAIN").count() == 2,
            "expected domain->infra violation in both Python and TS; got: {diags:#?}"
        );
        assert!(ids.contains(&"ARCH-CYCLE-001"), "got: {diags:#?}");
    }

    #[test]
    fn detects_java_fqn_references_without_imports_and_ignores_strings_and_comments() {
        let cfg = ArchitectureConfig {
            forbid: vec![ArchForbidRule {
                id: "ARCH-IO-001".to_string(),
                from: "com.acme.domain.**".to_string(),
                target: vec![
                    "java.nio.file.Files".to_string(),
                    "com.acme.infra.**".to_string(),
                ],
                message: Some("Domain must not access filesystem or infra".to_string()),
            }],
            layers: Vec::new(),
            forbid_cycles: false,
            cycle_slice_depth: None,
        };

        let java_src = r#"package com.acme.domain.order;

public class OrderService {
    // java.nio.file.Files.readString(null) inside line comment must be ignored
    /* com.acme.infra.DbClient inside block comment must be ignored */
    String doc = "java.nio.file.Files is mentioned in a string literal";

    public String load(java.nio.file.Path p) throws Exception {
        return java.nio.file.Files.readString(p);
    }

    public Object db() {
        return new com.acme.infra.DbClient();
    }
}
"#;

        let files = vec![wf(
            1,
            "src/main/java/com/acme/domain/order/OrderService.java",
            java_src,
        )];
        let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
        assert_eq!(
            diags.len(),
            2,
            "expected exactly 2 FQN violations, got: {diags:#?}"
        );
        assert!(diags.iter().all(|d| d.rule_id == "ARCH-IO-001"));
    }

    #[test]
    fn enforces_go_import_forbid_rules() {
        let cfg = ArchitectureConfig {
            forbid: vec![ArchForbidRule {
                id: "ARCH-GO-001".to_string(),
                from: "internal/domain".to_string(),
                target: vec!["internal/infra/**".to_string()],
                message: Some("domain must not import infra".to_string()),
            }],
            layers: Vec::new(),
            forbid_cycles: false,
            cycle_slice_depth: None,
        };
        let go_src = r#"package domain

import (
    "fmt"
    // "internal/infra/commented"
    db "internal/infra/postgres"
)
"#;
        let files = vec![wf(1, "internal/domain/order.go", go_src)];
        let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
        assert_eq!(diags.len(), 1, "expected 1 Go arch violation, got: {diags:#?}");
        assert_eq!(diags[0].rule_id, "ARCH-GO-001");
    }

    #[test]
    fn enforces_csharp_using_and_namespace_edges() {
        let cfg = ArchitectureConfig {
            forbid: vec![ArchForbidRule {
                id: "ARCH-CS-001".to_string(),
                from: "Acme.Domain.**".to_string(),
                target: vec!["Acme.Infra.**".to_string()],
                message: Some("Domain namespace must not depend on Infra".to_string()),
            }],
            layers: Vec::new(),
            forbid_cycles: false,
            cycle_slice_depth: None,
        };
        let cs_src = r#"
using System;
using Acme.Infra.Data;
using static Acme.Infra.Helpers.DbUtil;

namespace Acme.Domain.Orders;

public class OrderService {
    public void Run() {
        using var stream = new System.IO.MemoryStream();
    }
}
"#;
        let files = vec![wf(1, "src/Domain/OrderService.cs", cs_src)];
        let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
        assert_eq!(diags.len(), 2, "expected 2 C# arch violations, got {diags:#?}");
        assert!(diags.iter().all(|d| d.rule_id == "ARCH-CS-001"));
    }

    #[test]
    fn enforces_zig_import_forbid_rules() {
        let cfg = ArchitectureConfig {
            forbid: vec![ArchForbidRule {
                id: "ARCH-ZIG-001".to_string(),
                from: "src.domain.**".to_string(),
                target: vec!["infra.**".to_string(), "db_driver".to_string()],
                message: Some("Domain Zig modules must not import infra or db_driver".to_string()),
            }],
            layers: Vec::new(),
            forbid_cycles: false,
            cycle_slice_depth: None,
        };
        let zig_src = r#"
// const ignored = @import("infra/secret.zig");
const std = @import("std");
const db = @import("infra/postgres.zig");
const driver = @import("db_driver");
"#;
        let files = vec![wf(1, "src/domain/order.zig", zig_src)];
        let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
        assert_eq!(diags.len(), 2, "expected 2 Zig arch violations, got {diags:#?}");
        assert!(diags.iter().all(|d| d.rule_id == "ARCH-ZIG-001"));
    }

    #[test]
    fn enforces_cpp_include_forbid_rules() {
        let cfg = ArchitectureConfig {
            forbid: vec![ArchForbidRule {
                id: "ARCH-CPP-001".to_string(),
                from: "src.domain.**".to_string(),
                target: vec!["infra.**".to_string()],
                message: Some("Domain C++ translation units must not include infra headers".to_string()),
            }],
            layers: Vec::new(),
            forbid_cycles: false,
            cycle_slice_depth: None,
        };
        let cpp_src = r#"
#include <vector>
// #include "infra/commented.hpp"
#include "infra/db/postgres.hpp"
#include <infra/http_client.hpp>
int main() { return 0; }
"#;
        let files = vec![wf(1, "src/domain/order.cpp", cpp_src)];
        let diags = evaluate_workspace_architecture(&cfg, &files, &[]);
        assert_eq!(diags.len(), 2, "expected 2 C++ arch violations, got {diags:#?}");
        assert!(diags.iter().all(|d| d.rule_id == "ARCH-CPP-001"));
    }
}
