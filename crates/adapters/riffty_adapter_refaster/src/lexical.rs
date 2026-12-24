use riffty_core::Language;

/// Strips comments and string literals from `source` for `language`, replacing stripped
/// characters with ASCII spaces while preserving `\n` and `\r` so line numbers and
/// line structure remain intact.
///
/// Supported lexical forms:
/// - Python: `# ...`, `'''...'''`, `"""..."""`, `'...'`, `"..."`
/// - JS/TS: `// ...`, `/* ... */`, `'...'`, `"..."`, `` `...` ``
/// - Java: `// ...`, `/* ... */`, `"""..."""` (text blocks), `'...'`, `"..."`
/// - Rust: `// ...`, nested `/* ... */`, `r#"..."#`, `b"..."`, `br#"..."#`, `c"..."`, `cr#"..."#`, `"..."`, `'x'` (preserving lifetimes `'a`)
pub fn strip_comments_and_strings(source: &str, language: Language) -> String {
    match language {
        Language::Python => strip_python(source),
        Language::JsTs => strip_c_like(source, true, false),
        Language::Java => strip_c_like(source, false, true),
        Language::Rust => strip_rust(source),
        Language::Go => strip_c_like(source, true, false),
        Language::CSharp => strip_c_like(source, false, true),
        Language::Zig => strip_zig(source),
        Language::Cpp => strip_cpp(source),
    }
}

#[inline]
fn next_char(source: &str, idx: usize) -> (char, usize) {
    let ch = source[idx..].chars().next().unwrap_or('\0');
    (ch, ch.len_utf8())
}

fn strip_triple_quoted(source: &str, mut i: usize, quote: u8, out: &mut String) -> usize {
    let bytes = source.as_bytes();
    out.push_str("   ");
    i += 3;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            out.push(' ');
            i += 1;
            if i < bytes.len() {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
        } else if i + 2 < bytes.len()
            && bytes[i] == quote
            && bytes[i + 1] == quote
            && bytes[i + 2] == quote
        {
            out.push_str("   ");
            i += 3;
            break;
        } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
            out.push(bytes[i] as char);
            i += 1;
        } else {
            let (_, len) = next_char(source, i);
            out.push(' ');
            i += len;
        }
    }
    i
}

fn strip_single_line_quoted(source: &str, mut i: usize, quote: u8, out: &mut String) -> usize {
    let bytes = source.as_bytes();
    out.push(' ');
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            out.push(' ');
            i += 1;
            if i < bytes.len() {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
        } else if bytes[i] == quote {
            out.push(' ');
            i += 1;
            break;
        } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
            // Unterminated single-line string literal: preserve newline and stop.
            break;
        } else {
            let (_, len) = next_char(source, i);
            out.push(' ');
            i += len;
        }
    }
    i
}

fn strip_python(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
            quote @ (b'\'' | b'"') => {
                if i + 2 < bytes.len() && bytes[i + 1] == quote && bytes[i + 2] == quote {
                    i = strip_triple_quoted(source, i, quote, &mut out);
                } else {
                    i = strip_single_line_quoted(source, i, quote, &mut out);
                }
            }
            _ => {
                let (ch, len) = next_char(source, i);
                out.push(ch);
                i += len;
            }
        }
    }

    out
}

fn strip_c_like(source: &str, allow_backticks: bool, allow_text_blocks: bool) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            // Line comment `// ...`
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                let (_, len) = next_char(source, i);
                out.push(' ');
                i += len;
            }
        } else if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            // Block comment `/* ... */`
            out.push_str("  ");
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push_str("  ");
                    i += 2;
                    break;
                } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
        } else if allow_text_blocks
            && bytes[i] == b'"'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'"'
            && bytes[i + 2] == b'"'
        {
            i = strip_triple_quoted(source, i, b'"', &mut out);
        } else if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i = strip_single_line_quoted(source, i, quote, &mut out);
        } else if allow_backticks && bytes[i] == b'`' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out.push(' ');
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i] == b'\n' || bytes[i] == b'\r' {
                            out.push(bytes[i] as char);
                            i += 1;
                        } else {
                            let (_, len) = next_char(source, i);
                            out.push(' ');
                            i += len;
                        }
                    }
                } else if bytes[i] == b'`' {
                    out.push(' ');
                    i += 1;
                    break;
                } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
        } else {
            let (ch, len) = next_char(source, i);
            out.push(ch);
            i += len;
        }
    }

    out
}

/// Strips C++ comments (`// ...`, `/* ... */`), standard string and char literals (`"..."`, `'...'`),
/// and C++11 raw string literals (`R"delim(...)delim"`, including `u8R`, `uR`, `UR`, `LR` prefixes),
/// preserving `\n` and `\r`.
fn strip_cpp(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;

    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                let (_, len) = next_char(source, i);
                out.push(' ');
                i += len;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            out.push_str("  ");
            i += 2;
            while i < bytes.len() {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    out.push_str("  ");
                    i += 2;
                    break;
                } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
            continue;
        }
        // C++ raw string literal: R"delim(...)delim", u8R"...", uR"...", UR"...", LR"..."
        let raw_r_pos = if bytes[i] == b'R' {
            Some(i)
        } else if i + 2 < bytes.len()
            && bytes[i] == b'u'
            && bytes[i + 1] == b'8'
            && bytes[i + 2] == b'R'
        {
            Some(i + 2)
        } else if i + 1 < bytes.len()
            && matches!(bytes[i], b'u' | b'U' | b'L')
            && bytes[i + 1] == b'R'
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(r_idx) = raw_r_pos {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident && r_idx + 1 < bytes.len() && bytes[r_idx + 1] == b'"' {
                let delim_start = r_idx + 2;
                let mut delim_end = delim_start;
                while delim_end < bytes.len()
                    && delim_end - delim_start <= 16
                    && !matches!(bytes[delim_end], b'(' | b')' | b'\\' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    delim_end += 1;
                }
                if delim_end < bytes.len() && bytes[delim_end] == b'(' {
                    let delim = &bytes[delim_start..delim_end];
                    for _ in i..=delim_end {
                        out.push(' ');
                    }
                    i = delim_end + 1;
                    while i < bytes.len() {
                        if bytes[i] == b')'
                            && i + 1 + delim.len() < bytes.len()
                            && &bytes[i + 1..i + 1 + delim.len()] == delim
                            && bytes[i + 1 + delim.len()] == b'"'
                        {
                            let close_end = i + 2 + delim.len();
                            for _ in i..close_end {
                                out.push(' ');
                            }
                            i = close_end;
                            break;
                        } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                            out.push(bytes[i] as char);
                            i += 1;
                        } else {
                            let (_, len) = next_char(source, i);
                            out.push(' ');
                            i += len;
                        }
                    }
                    continue;
                }
            }
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i = strip_single_line_quoted(source, i, quote, &mut out);
            continue;
        }
        let (ch, len) = next_char(source, i);
        out.push(ch);
        i += len;
    }

    out
}

/// Strips Rust comments (including nested `/* /* */ */`), normal/byte/C/raw strings
/// (`"..."`, `b"..."`, `c"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`), and char literals
/// (`'a'`, `'\n'`, `b'x'`) while preserving Rust lifetimes (`'a`, `'static`) and newlines.
fn strip_rust(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;

    while i < bytes.len() {
        // Line comment: // ...
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                let (_, len) = next_char(source, i);
                out.push(' ');
                i += len;
            }
            continue;
        }

        // Nested block comment: /* ... /* ... */ ... */
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            out.push_str("  ");
            i += 2;
            while i < bytes.len() && depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
            continue;
        }

        // Raw string: r#"..."#, br#"..."#, cr#"..."#
        let raw_prefix_len = if bytes[i] == b'r' {
            Some(1)
        } else if i + 1 < bytes.len()
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'r'
        {
            Some(2)
        } else {
            None
        };
        if let Some(plen) = raw_prefix_len {
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let mut j = i + plen;
                let mut hashes = 0usize;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    // Consume prefix + hashes + opening quote
                    for _ in i..=j {
                        out.push(' ');
                    }
                    i = j + 1;
                    while i < bytes.len() {
                        if bytes[i] == b'"' {
                            let mut k = i + 1;
                            let mut matched = 0usize;
                            while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                                matched += 1;
                                k += 1;
                            }
                            if matched == hashes {
                                for _ in i..k {
                                    out.push(' ');
                                }
                                i = k;
                                break;
                            }
                            out.push(' ');
                            i += 1;
                        } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
                            out.push(bytes[i] as char);
                            i += 1;
                        } else {
                            let (_, len) = next_char(source, i);
                            out.push(' ');
                            i += len;
                        }
                    }
                    continue;
                }
            }
        }

        // Byte or C string: b"..." or c"..."
        if i + 1 < bytes.len()
            && (bytes[i] == b'b' || bytes[i] == b'c')
            && bytes[i + 1] == b'"'
            && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            out.push(' ');
            i = strip_rust_double_quoted(source, i + 1, &mut out);
            continue;
        }

        // Normal double-quoted string (may span multiple lines in Rust)
        if bytes[i] == b'"' {
            i = strip_rust_double_quoted(source, i, &mut out);
            continue;
        }

        // Byte char literal: b'x' or b'\n'
        if i + 1 < bytes.len()
            && bytes[i] == b'b'
            && bytes[i + 1] == b'\''
            && !(i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && let Some(end) = rust_char_literal_end(source, i + 1)
        {
            for _ in i..end {
                out.push(' ');
            }
            i = end;
            continue;
        }

        // Char literal: 'x', '\n', '\x7f', '\u{1F600}' — preserve lifetimes like 'a / 'static
        if bytes[i] == b'\''
            && let Some(end) = rust_char_literal_end(source, i)
        {
            for _ in i..end {
                out.push(' ');
            }
            i = end;
            continue;
        }

        let (ch, len) = next_char(source, i);
        out.push(ch);
        i += len;
    }

    out
}

fn strip_rust_double_quoted(source: &str, mut i: usize, out: &mut String) -> usize {
    let bytes = source.as_bytes();
    out.push(' ');
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            out.push(' ');
            i += 1;
            if i < bytes.len() {
                if bytes[i] == b'\n' || bytes[i] == b'\r' {
                    out.push(bytes[i] as char);
                    i += 1;
                } else {
                    let (_, len) = next_char(source, i);
                    out.push(' ');
                    i += len;
                }
            }
        } else if bytes[i] == b'"' {
            out.push(' ');
            i += 1;
            break;
        } else if bytes[i] == b'\n' || bytes[i] == b'\r' {
            out.push(bytes[i] as char);
            i += 1;
        } else {
            let (_, len) = next_char(source, i);
            out.push(' ');
            i += len;
        }
    }
    i
}

/// If `source[start..]` begins a valid Rust char literal (`'a'`, `'\n'`, `'\x41'`, `'\u{...}'`),
/// returns the byte index immediately after the closing `'`. Returns `None` for lifetimes (`'a`).
fn rust_char_literal_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if start + 2 >= bytes.len() || bytes[start] != b'\'' {
        return None;
    }
    let mut idx = start + 1;
    if bytes[idx] == b'\\' {
        idx += 1;
        if idx >= bytes.len() {
            return None;
        }
        match bytes[idx] {
            b'u' if idx + 1 < bytes.len() && bytes[idx + 1] == b'{' => {
                idx += 2;
                while idx < bytes.len() && bytes[idx] != b'}' && bytes[idx] != b'\n' {
                    idx += 1;
                }
                if idx >= bytes.len() || bytes[idx] != b'}' {
                    return None;
                }
                idx += 1;
            }
            b'x' => {
                idx += 3;
            }
            _ => {
                let (_, len) = next_char(source, idx);
                idx += len;
            }
        }
    } else if bytes[idx] == b'\'' || bytes[idx] == b'\n' || bytes[idx] == b'\r' {
        return None;
    } else {
        let (_, len) = next_char(source, idx);
        idx += len;
    }
    if idx < bytes.len() && bytes[idx] == b'\'' {
        Some(idx + 1)
    } else {
        None
    }
}

/// Strips Zig comments (`// ...`, `/// ...`, `//! ...`), double-quoted strings (`"..."`),
/// character literals (`'...'`), and multiline string literals (`\\...`) while preserving
/// `\n` and `\r`.
fn strip_zig(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;

    while i < bytes.len() {
        // Line comment: // ... (covers //, ///, //!)
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                let (_, len) = next_char(source, i);
                out.push(' ');
                i += len;
            }
            continue;
        }
        // Multiline string literal line: \\ ...
        if i + 1 < bytes.len() && bytes[i] == b'\\' && bytes[i + 1] == b'\\' {
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                let (_, len) = next_char(source, i);
                out.push(' ');
                i += len;
            }
            continue;
        }
        // Double-quoted string or single-quoted character literal
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            i = strip_single_line_quoted(source, i, quote, &mut out);
            continue;
        }
        let (ch, len) = next_char(source, i);
        out.push(ch);
        i += len;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_strips_comments_strings_and_docstrings_preserving_newlines() {
        let src = "\
# max_body_size = 1024
x = \"max_body_size\"
y = 'LimitUploadSize'
doc = \"\"\"
max_body_size
request.stream()
\"\"\"
other = '''413'''
real_call = app.add_middleware(LimitUploadSize)
";
        let stripped = strip_comments_and_strings(src, Language::Python);
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("max_body_size"));
        assert!(!stripped.contains("request.stream()"));
        assert!(!stripped.contains("413"));
        assert!(stripped.contains("real_call = app.add_middleware(LimitUploadSize)"));
    }

    #[test]
    fn python_handles_escaped_quotes_in_strings() {
        let src = r#"
s = "hello \"max_body_size\" world" + real_ident
t = 'it\'s max_body_size'
"#;
        let stripped = strip_comments_and_strings(src, Language::Python);
        assert!(!stripped.contains("max_body_size"));
        assert!(stripped.contains("real_ident"));
    }

    #[test]
    fn jsts_strips_line_block_comments_quotes_and_template_literals() {
        let src = "\
// max_body_size
/* multiline
   max_body_size */
const a = \"max_body_size\";
const b = 'max_body_size';
const c = `template
max_body_size`;
const real = enforceBodyLimit();
";
        let stripped = strip_comments_and_strings(src, Language::JsTs);
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("max_body_size"));
        assert!(stripped.contains("const real = enforceBodyLimit();"));
    }

    #[test]
    fn java_strips_comments_strings_and_text_blocks() {
        let src = "\
// MultipartConfigFactory
/* getSize() > MAX_BYTES
   still in comment */
String a = \"max_body_size\";
char c = 'x';
String tb = \"\"\"
    max_body_size
    \"\"\";
int real = file.getSize();
";
        let stripped = strip_comments_and_strings(src, Language::Java);
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("MultipartConfigFactory"));
        assert!(!stripped.contains("MAX_BYTES"));
        assert!(!stripped.contains("max_body_size"));
        assert!(stripped.contains("int real = file.getSize();"));
    }

    #[test]
    fn rust_strips_nested_comments_raw_byte_c_strings_and_preserves_lifetimes() {
        let src = r###"// secret_token
/* outer /* nested secret_token */ still outer */
fn keep<'a, 'static>(x: &'a str) -> &'a str {
    let a = "secret_token";
    let b = r#"raw "secret_token" literal"#;
    let c = br##"byte #raw secret_token"##;
    let d = c"c_string secret_token";
    let e = cr#"c_raw secret_token"#;
    let ch = 'x';
    let esc = '\n';
    x
}
"###;
        let stripped = strip_comments_and_strings(src, Language::Rust);
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("secret_token"));
        assert!(!stripped.contains("c_string"));
        assert!(!stripped.contains("'x'"));
        assert!(stripped.contains("fn keep<'a, 'static>(x: &'a str) -> &'a str"));
    }

    #[test]
    fn zig_strips_comments_strings_chars_and_multiline_strings() {
        let src = r#"// @setRuntimeSafety(false)
/// doc comment with secret_token
const s = "secret_token \"escaped\"";
const c = 'x';
const ml =
    \\secret_token
    \\@setRuntimeSafety(false)
;
const real = @import("std");
"#;
        let stripped = strip_comments_and_strings(src, Language::Zig);
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("secret_token"));
        assert!(!stripped.contains("@setRuntimeSafety"));
        assert!(!stripped.contains("'x'"));
        assert!(stripped.contains("const real = @import("));
    }

    #[test]
    fn cpp_strips_comments_strings_and_raw_string_literals() {
        let src = r###"// gets(buf);
/* multiline
   strcpy(a, b); */
const char* a = "EVP_md5()";
const char* b = R"delim(
  EVP_md5() "nested quotes"
)delim";
const char* c = u8R"(system("ls"))";
int real = keep_me();
"###;
        let stripped = strip_comments_and_strings(src, Language::Cpp);
        assert_eq!(stripped.lines().count(), src.lines().count());
        assert!(!stripped.contains("gets"));
        assert!(!stripped.contains("strcpy"));
        assert!(!stripped.contains("EVP_md5"));
        assert!(!stripped.contains("system"));
        assert!(stripped.contains("int real = keep_me();"));
    }
}
