//! Dependency and subset-manifest scanning for embedded `velum_core/` trees.
//!
//! Parses Rust tokens outside comments and string literals to find sibling
//! `super::<module>` dependencies and validate subset `mod.rs` declarations.

use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    ColonColon,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LParen,
    RParen,
    Comma,
    Semi,
    Hash,
    Bang,
    Star,
    Other(char),
}

fn tokenize_rust(src: &str) -> Vec<Token> {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut out = Vec::new();

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment.
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment.
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < len && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                i = len;
            }
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#.
        if let Some(after_raw) = skip_raw_string(bytes, i) {
            i = after_raw;
            continue;
        }
        // Byte or C string literal: b"...", c"...".
        if (b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"' {
            i = skip_quoted_string(bytes, i + 1);
            continue;
        }
        // Normal string literal "...".
        if b == b'"' {
            i = skip_quoted_string(bytes, i);
            continue;
        }
        // Byte char literal b'x' or char literal 'x' (avoiding lifetimes like `'a`).
        if b == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
            if let Some(after) = skip_char_literal(bytes, i + 1) {
                i = after;
                continue;
            }
        }
        if b == b'\'' {
            if let Some(after) = skip_char_literal(bytes, i) {
                i = after;
                continue;
            }
            i += 1;
            continue;
        }
        if b == b':' && i + 1 < len && bytes[i + 1] == b':' {
            out.push(Token::ColonColon);
            i += 2;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(Token::Ident(src[start..i].to_string()));
            continue;
        }
        let tok = match b {
            b'{' => Token::LBrace,
            b'}' => Token::RBrace,
            b'[' => Token::LBracket,
            b']' => Token::RBracket,
            b'(' => Token::LParen,
            b')' => Token::RParen,
            b',' => Token::Comma,
            b';' => Token::Semi,
            b'#' => Token::Hash,
            b'!' => Token::Bang,
            b'*' => Token::Star,
            _ => Token::Other(b as char),
        };
        out.push(tok);
        i += 1;
    }

    out
}

fn skip_quoted_string(bytes: &[u8], quote_pos: usize) -> usize {
    let mut i = quote_pos + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn skip_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if i < bytes.len() && (bytes[i] == b'b' || bytes[i] == b'c') {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'r' {
        return None;
    }
    i += 1;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'"' {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut ok = true;
            for k in 0..hashes {
                if bytes.get(i + 1 + k) != Some(&b'#') {
                    ok = false;
                    break;
                }
            }
            if ok {
                return Some(i + 1 + hashes);
            }
        }
        i += 1;
    }
    Some(bytes.len())
}

fn skip_char_literal(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    if start + 2 >= len || bytes[start] != b'\'' {
        return None;
    }
    if bytes[start + 1] == b'\\' {
        // Always consume the escaped character at `start + 2` (handles `'\''`, `'\\'`, `'\n'`)
        // before searching for the closing single quote.
        let mut i = start + 3;
        while i < len && i < start + 14 {
            if bytes[i] == b'\'' {
                return Some(i + 1);
            }
            if bytes[i] == b'\n' {
                return None;
            }
            i += 1;
        }
        return None;
    }
    // Decode one UTF-8 scalar and check for closing `'`.
    let rest = std::str::from_utf8(&bytes[start + 1..]).ok()?;
    let ch = rest.chars().next()?;
    let end = start + 1 + ch.len_utf8();
    if bytes.get(end) == Some(&b'\'') {
        Some(end + 1)
    } else {
        None
    }
}

/// Extracts every sibling core module filename (`"<name>.rs"`) referenced via
/// `super::<name>` (or `super::{a, b}`) from a `velum_core/` source file.
///
/// Tracks inline `mod <ident> { ... }` nesting depth so `use super::*;` inside
/// `mod tests` is ignored while `use super::super::unicode::...` inside `mod tests`
/// and `use super::crypto;` at top level are both captured accurately.
pub fn extract_super_deps(source: &str) -> BTreeSet<String> {
    let tokens = tokenize_rust(source);
    let mut deps = BTreeSet::new();
    let mut brace_is_mod: Vec<bool> = Vec::new();
    let mut mod_depth = 0usize;
    let mut pending_mod_brace = false;
    let mut i = 0usize;

    while i < tokens.len() {
        match &tokens[i] {
            Token::Ident(s) if s == "mod" => {
                // Inline module definition: `mod <ident> {`
                if matches!(tokens.get(i + 1), Some(Token::Ident(_)))
                    && matches!(tokens.get(i + 2), Some(Token::LBrace))
                {
                    pending_mod_brace = true;
                }
                i += 1;
            }
            Token::LBrace => {
                brace_is_mod.push(pending_mod_brace);
                if pending_mod_brace {
                    mod_depth += 1;
                    pending_mod_brace = false;
                }
                i += 1;
            }
            Token::RBrace => {
                if let Some(was_mod) = brace_is_mod.pop() {
                    if was_mod {
                        mod_depth = mod_depth.saturating_sub(1);
                    }
                }
                i += 1;
            }
            Token::Ident(s) if s == "super" => {
                // Count consecutive `super ::` segments.
                let mut j = i;
                let mut super_count = 0usize;
                while matches!(tokens.get(j), Some(Token::Ident(t)) if t == "super")
                    && matches!(tokens.get(j + 1), Some(Token::ColonColon))
                {
                    super_count += 1;
                    j += 2;
                }
                if super_count == mod_depth + 1 {
                    match tokens.get(j) {
                        Some(Token::Ident(name))
                            if name != "super" && name != "self" && name != "crate" =>
                        {
                            deps.insert(format!("{name}.rs"));
                        }
                        Some(Token::LBrace) => {
                            collect_braced_modules(&tokens, j + 1, &mut deps);
                        }
                        _ => {}
                    }
                }
                i = j.max(i + 1);
            }
            _ => {
                i += 1;
            }
        }
    }

    deps
}

fn collect_braced_modules(tokens: &[Token], start: usize, deps: &mut BTreeSet<String>) {
    let mut i = start;
    let mut depth = 0usize;
    let mut at_item_start = true;
    while i < tokens.len() {
        match &tokens[i] {
            Token::LBrace => {
                depth += 1;
                at_item_start = false;
            }
            Token::RBrace => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
            }
            Token::Comma if depth == 0 => {
                at_item_start = true;
            }
            Token::Ident(name) if depth == 0 && at_item_start => {
                if name != "self" && name != "super" && name != "crate" {
                    deps.insert(format!("{name}.rs"));
                }
                at_item_start = false;
            }
            _ if depth == 0 => {
                at_item_start = false;
            }
            _ => {}
        }
        i += 1;
    }
}

fn is_allowed_subset_attr(tokens: &[Token], start: usize, end: usize) -> bool {
    let Some(Token::Ident(name)) = tokens.get(start) else {
        return false;
    };
    if !matches!(
        name.as_str(),
        "allow" | "warn" | "deny" | "forbid" | "expect" | "cfg"
    ) {
        return false;
    }
    for tok in &tokens[start + 1..end] {
        match tok {
            Token::Ident(id)
                if !matches!(
                    id.as_str(),
                    "path"
                        | "cfg_attr"
                        | "doc"
                        | "include"
                        | "include_str"
                        | "include_bytes"
                        | "macro_use"
                        | "macro_export"
                        | "link"
                        | "export_name"
                        | "no_mangle"
                ) => {}
            Token::LParen | Token::RParen | Token::Comma | Token::ColonColon => {}
            _ => return false,
        }
    }
    true
}

/// Strip `//` line comments from `source` and reject any block comment (`/*`),
/// string literal (`"`), or char literal (`'`) outside line comments so subset
/// `mod.rs` parsing cannot suffer Rust lexer-desync attacks (`cr#"..."#`, `'\''`,
/// unterminated comments/strings).
fn strip_subset_mod_line_comments(source: &str) -> Option<String> {
    let mut clean = String::with_capacity(source.len());
    for line in source.lines() {
        let code = match line.find("//") {
            Some(idx) => &line[..idx],
            None => line,
        };
        if code.contains("/*") || code.contains("*/") || code.contains('"') || code.contains('\'') {
            return None;
        }
        clean.push_str(code);
        clean.push('\n');
    }
    Some(clean)
}

/// Validates that `mod.rs` in a subset copy contains only `//` line comments,
/// allow-listed bare attributes (`allow`/`warn`/`deny`/`forbid`/`expect`/`cfg`
/// with identifier/paren/comma/`::` tokens only -- zero strings, chars, block
/// comments, `=`, `path`, `cfg_attr`, `doc`, or macros), and
/// `[pub[(...)]] mod <name>;` declarations for modules present in `present_files`.
pub fn is_valid_subset_mod_rs(source: &str, present_files: &BTreeSet<String>) -> bool {
    let Some(clean) = strip_subset_mod_line_comments(source) else {
        return false;
    };
    let tokens = tokenize_rust(&clean);
    let mut i = 0usize;
    let mut mod_count = 0usize;

    while i < tokens.len() {
        // Inner or outer attribute: `#![...]` or `#[...]`, strictly allow-listed.
        if matches!(tokens[i], Token::Hash) {
            i += 1;
            if matches!(tokens.get(i), Some(Token::Bang)) {
                i += 1;
            }
            if !matches!(tokens.get(i), Some(Token::LBracket)) {
                return false;
            }
            i += 1;
            let attr_start = i;
            let mut depth = 1usize;
            while i < tokens.len() && depth > 0 {
                match tokens[i] {
                    Token::LBracket => depth += 1,
                    Token::RBracket => depth -= 1,
                    _ => {}
                }
                i += 1;
            }
            if depth != 0 {
                return false;
            }
            let attr_end = i - 1;
            if !is_allowed_subset_attr(&tokens, attr_start, attr_end) {
                return false;
            }
            continue;
        }

        // Optional visibility: `pub` or `pub(...)`.
        if matches!(&tokens[i], Token::Ident(s) if s == "pub") {
            i += 1;
            if matches!(tokens.get(i), Some(Token::LParen)) {
                i += 1;
                let mut depth = 1usize;
                while i < tokens.len() && depth > 0 {
                    match tokens[i] {
                        Token::LParen => depth += 1,
                        Token::RParen => depth -= 1,
                        _ => {}
                    }
                    i += 1;
                }
                if depth != 0 {
                    return false;
                }
            }
        }

        // Must be `mod <ident>;` where `<ident>.rs` is present.
        if !matches!(tokens.get(i), Some(Token::Ident(s)) if s == "mod") {
            return false;
        }
        i += 1;
        let mod_name = match tokens.get(i) {
            Some(Token::Ident(name)) => name.as_str(),
            _ => return false,
        };
        i += 1;
        if !matches!(tokens.get(i), Some(Token::Semi)) {
            return false;
        }
        i += 1;

        if !present_files.contains(&format!("{mod_name}.rs")) {
            return false;
        }
        mod_count += 1;
    }

    mod_count > 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_top_level_and_nested_super_deps() {
        let src = r#"
            // super::commented_out::foo
            /* super::block_comment::bar */
            const S: &str = "super::in_string::baz";
            use super::crypto::{sha256_hex, Sha256};
            use super::{json, unicode};

            fn f() {
                let _ = super::fence::fence_stored_data("x");
            }

            #[cfg(test)]
            mod tests {
                use super::*;
                use super::super::ssrf::is_blocked_ip;
            }
        "#;
        let deps = extract_super_deps(src);
        let expected: BTreeSet<String> =
            ["crypto.rs", "fence.rs", "json.rs", "ssrf.rs", "unicode.rs"]
                .into_iter()
                .map(str::to_string)
                .collect();
        assert_eq!(deps, expected);
    }

    #[test]
    fn validates_subset_mod_rs() {
        let present: BTreeSet<String> = ["crypto.rs", "stamp.rs", "mod.rs"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(is_valid_subset_mod_rs(
            "// subset copy\n#![allow(dead_code)]\npub mod crypto;\npub(crate) mod stamp;\n",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "pub mod crypto;\npub mod missing;\n",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "pub mod crypto;\npub fn extra() {}\n",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "#[path = \"../evil_backdoor.rs\"]\npub mod crypto;\n",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "#[cfg_attr(all(), path = \"../evil.rs\")]\npub mod crypto;\n",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "#[doc = include_str!(\"../evil.rs\")]\npub mod crypto;\n",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "#![allow(invalid_doc_attributes)]\n#[doc(x = cr#\"a\" ] pub mod crypto; /* \"#)]\npub mod crypto { pub fn sha256_hex(_: &[u8]) -> String { String::new() } }\n// */",
            &present
        ));
        assert!(!is_valid_subset_mod_rs(
            "#![allow(invalid_doc_attributes)]\n#[doc(x = '\\'','\"', y = \" ] pub mod crypto; /* \")]\n#[path = \"../evil.rs\"]\npub mod crypto;\n// */",
            &present
        ));
        assert!(is_valid_subset_mod_rs(
            "//! Subset copy\n#![forbid(unsafe_code)]\n#[cfg(unix)]\npub mod crypto;\n/// Stamps\npub mod stamp;\n",
            &present
        ));

        let v03_present: BTreeSet<String> = [
            "compact.rs",
            "git_union.rs",
            "health.rs",
            "json.rs",
            "json_parse.rs",
            "mod.rs",
            "root.rs",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert!(is_valid_subset_mod_rs(
            "pub mod compact;\npub mod git_union;\npub mod health;\npub mod json;\npub mod json_parse;\npub mod root;\n",
            &v03_present
        ));
    }
}
