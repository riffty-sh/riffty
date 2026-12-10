use riffty_core::Language;

/// Strips comments and string literals from `source` for `language`, replacing stripped
/// characters with ASCII spaces while preserving `\n` and `\r` so line numbers and
/// line structure remain intact.
///
/// Supported lexical forms:
/// - Python: `# ...`, `'''...'''`, `"""..."""`, `'...'`, `"..."`
/// - JS/TS: `// ...`, `/* ... */`, `'...'`, `"..."`, `` `...` ``
/// - Java: `// ...`, `/* ... */`, `"""..."""` (text blocks), `'...'`, `"..."`
pub fn strip_comments_and_strings(source: &str, language: Language) -> String {
    match language {
        Language::Python => strip_python(source),
        Language::JsTs => strip_c_like(source, true, false),
        Language::Java => strip_c_like(source, false, true),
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
}
