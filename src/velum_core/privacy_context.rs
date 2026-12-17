//! Pass 3 of the privacy scanner: context-aware assignment scanner and quote extractor.

use super::privacy::{tick, Span};
use super::privacy_context_eval::{classify_sensitive_ident, should_redact_context_value};
use super::privacy_tokens_helpers::{escape_len_at, exact_sentinel_len_at, MAX_QUOTE_BACKSLASHES};

/// 5 unescaped quote kinds plus escaped `"` and `'` for 1..=MAX_QUOTE_BACKSLASHES.
const QUOTE_KINDS: usize = 5 + 2 * MAX_QUOTE_BACKSLASHES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SecretKind {
    Password,
    Token,
    Secret,
    Key,
}

impl SecretKind {
    pub(super) fn rule_name(self) -> &'static str {
        match self {
            SecretKind::Password => "context_password",
            SecretKind::Token => "context_token",
            SecretKind::Secret => "context_secret",
            SecretKind::Key => "context_key",
        }
    }

    pub(super) fn entropy_threshold(self) -> f64 {
        match self {
            SecretKind::Password => 2.5,
            SecretKind::Token | SecretKind::Secret | SecretKind::Key => 3.0,
        }
    }
}

enum CloseQuote {
    Literal(&'static str),
    Escaped { backslashes: usize, quote: u8 },
}

struct OpenQuote {
    q_idx: usize,
    open_len: usize,
    close: CloseQuote,
}

pub(super) fn scan_context_assignments(input: &str, covered: &[Span]) -> Vec<Span> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut cov_idx = 0usize;
    let mut i = 0usize;
    // Per-quote-kind watermarks guaranteeing O(N) total scan time on unclosed quotes
    // and nested asymmetric quotes (such as repeated curly quotes on one line).
    let mut no_close_until = [0usize; QUOTE_KINDS];
    let mut in_unredacted_until = [0usize; QUOTE_KINDS];

    while i < len {
        while cov_idx < covered.len() && covered[cov_idx].end <= i {
            cov_idx += 1;
        }
        if cov_idx < covered.len() && i >= covered[cov_idx].start {
            i = covered[cov_idx].end;
            continue;
        }

        tick(1);
        // Skip escape sequences (`\n`, `\t`, `\xHH`, `\uHHHH`, `%HH`) so their trailing
        // letter or hex digit does not merge into the identifier that follows.
        let esc = escape_len_at(bytes, i);
        if esc > 0 {
            i += esc;
            continue;
        }

        // Scan identifier tokens `[A-Za-z_][A-Za-z0-9_-]*` (possibly preceded by `--` CLI flag).
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let ident_start = i;
        let mut ident_end = i + 1;
        while ident_end < len
            && (bytes[ident_end].is_ascii_alphanumeric()
                || bytes[ident_end] == b'_'
                || bytes[ident_end] == b'-')
        {
            ident_end += 1;
        }
        tick(ident_end - ident_start);
        let ident = &input[ident_start..ident_end];
        let kind = match classify_sensitive_ident(ident) {
            Some(k) => k,
            None => {
                i = ident_end;
                continue;
            }
        };

        // Advance past optional closing quote around JSON/TOML key name (`"api_key": "..."`
        // or escaped `\"password\":\"...\"`).
        let mut k = ident_end;
        if ident_start > 0 && (bytes[ident_start - 1] == b'"' || bytes[ident_start - 1] == b'\'') {
            let quote_byte = bytes[ident_start - 1];
            let mut qk = k;
            while qk < len && bytes[qk] == b'\\' && qk - k < MAX_QUOTE_BACKSLASHES {
                qk += 1;
            }
            if qk < len && bytes[qk] == quote_byte {
                k = qk + 1;
            }
        }

        // Parse separator: `=`, `:`, `:=`, or horizontal whitespace + quoted value.
        let ws_start = k;
        while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        let had_ws = k > ws_start;

        let mut require_quoted = false;
        if k + 1 < len && bytes[k] == b':' && bytes[k + 1] == b'=' {
            k += 2;
        } else if k < len && bytes[k] == b'=' {
            // Skip `==` and `=>` comparisons / arrow functions.
            if k + 1 < len && (bytes[k + 1] == b'=' || bytes[k + 1] == b'>') {
                i = ident_end;
                continue;
            }
            k += 1;
        } else if k < len && bytes[k] == b':' {
            // Skip Rust/C++ `::` path separator and URL `://`.
            if k + 1 < len && (bytes[k + 1] == b':' || bytes[k + 1] == b'/') {
                i = ident_end;
                continue;
            }
            k += 1;
        } else if had_ws && starts_with_open_quote(input, k).is_some() {
            require_quoted = true;
        } else {
            i = ident_end;
            continue;
        }

        // Skip horizontal whitespace after separator.
        while k < len && (bytes[k] == b' ' || bytes[k] == b'\t') {
            k += 1;
        }
        if k >= len || bytes[k] == b'\n' || bytes[k] == b'\r' {
            i = ident_end;
            continue;
        }

        // Extract value span (quoted or unquoted).
        let (val_start, val_end, next_pos, quote_kind) = if let Some(oq) =
            starts_with_open_quote(input, k)
        {
            let inner_start = k + oq.open_len;
            if inner_start < no_close_until[oq.q_idx] || inner_start < in_unredacted_until[oq.q_idx]
            {
                i = ident_end;
                continue;
            }
            match find_closing_quote(input, inner_start, &oq.close) {
                Ok((inner_end, after_close)) => {
                    (inner_start, inner_end, after_close, Some(oq.q_idx))
                }
                Err(stop_pos) => {
                    no_close_until[oq.q_idx] = stop_pos;
                    i = ident_end;
                    continue;
                }
            }
        } else if require_quoted {
            i = ident_end;
            continue;
        } else {
            let end = scan_unquoted_value(bytes, k, len);
            (k, end, end, None)
        };

        if val_start >= val_end {
            i = next_pos.max(ident_end);
            continue;
        }

        // Skip if already covered by Pass 1 or Pass 2 (more specific rule wins).
        if overlaps_any(covered, val_start, val_end) {
            i = advance_unredacted(
                ident_end,
                val_start,
                next_pos,
                quote_kind,
                &mut in_unredacted_until,
            );
            continue;
        }

        let raw_val = &input[val_start..val_end];
        // Chained assignment (`secret: awsSecretAccessKey=<val>`, `secret: dbPassword="<val>"`,
        // `password: prod_key_2026: <val>`, `secret: custom = <val>`, `secret: custom="<val>"`):
        // when an unquoted plain identifier is followed by `=` or `:` (not `://`), never redact
        // the inner key name. If the inner key is itself sensitive, advance so it is scanned with
        // its own rule; otherwise scan its quoted or unquoted RHS under the outer `kind`.
        if quote_kind.is_none() && is_chained_key_ident(raw_val) {
            let mut sep = val_end;
            while sep < len && (bytes[sep] == b' ' || bytes[sep] == b'\t') {
                sep += 1;
            }
            let is_eq = sep < len && bytes[sep] == b'=' && bytes.get(sep + 1) != Some(&b'=');
            let is_colon = sep < len
                && bytes[sep] == b':'
                && !(sep + 2 < len && bytes[sep + 1] == b'/' && bytes[sep + 2] == b'/');
            if is_eq || is_colon {
                if classify_sensitive_ident(raw_val).is_some() {
                    i = ident_end;
                    continue;
                }
                let mut rhs_k = sep + 1;
                if bytes[sep] == b':' && rhs_k < len && bytes[rhs_k] == b'=' {
                    rhs_k += 1;
                }
                while rhs_k < len && (bytes[rhs_k] == b' ' || bytes[rhs_k] == b'\t') {
                    rhs_k += 1;
                }
                if let Some(oq) = starts_with_open_quote(input, rhs_k) {
                    let inner_start = rhs_k + oq.open_len;
                    if let Ok((inner_end, after_close)) =
                        find_closing_quote(input, inner_start, &oq.close)
                    {
                        if inner_start < inner_end
                            && !overlaps_any(covered, inner_start, inner_end)
                            && should_redact_context_value(
                                &input[inner_start..inner_end],
                                kind,
                                true,
                            )
                        {
                            spans.push(Span {
                                start: inner_start,
                                end: inner_end,
                                rule: kind.rule_name(),
                            });
                            i = after_close.max(ident_end);
                            continue;
                        }
                    }
                } else {
                    let rhs_end = scan_unquoted_value(bytes, rhs_k, len);
                    if rhs_k < rhs_end
                        && !overlaps_any(covered, rhs_k, rhs_end)
                        && should_redact_context_value(&input[rhs_k..rhs_end], kind, false)
                    {
                        spans.push(Span {
                            start: rhs_k,
                            end: rhs_end,
                            rule: kind.rule_name(),
                        });
                        i = rhs_end.max(ident_end);
                        continue;
                    }
                }
                i = ident_end;
                continue;
            }
        }
        if !raw_val.eq_ignore_ascii_case(ident)
            && should_redact_context_value(raw_val, kind, quote_kind.is_some())
        {
            spans.push(Span {
                start: val_start,
                end: val_end,
                rule: kind.rule_name(),
            });
            i = next_pos.max(ident_end);
        } else {
            // Do not skip past an unredacted value: e.g. in `secret: AWS_SECRET_ACCESS_KEY=<val>`,
            // `AWS_SECRET_ACCESS_KEY` is itself the key of the real assignment that follows.
            i = advance_unredacted(
                ident_end,
                val_start,
                next_pos,
                quote_kind,
                &mut in_unredacted_until,
            );
        }
    }

    spans
}

fn advance_unredacted(
    ident_end: usize,
    val_start: usize,
    next_pos: usize,
    quote_kind: Option<usize>,
    in_unredacted_until: &mut [usize; QUOTE_KINDS],
) -> usize {
    match quote_kind {
        None => ident_end,
        Some(q_idx) => {
            if val_start >= in_unredacted_until[q_idx] {
                in_unredacted_until[q_idx] = next_pos;
                ident_end
            } else {
                next_pos.max(ident_end)
            }
        }
    }
}

fn is_chained_key_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn overlaps_any(covered: &[Span], start: usize, end: usize) -> bool {
    // Binary search for the first covered span with `span.end > start`.
    let idx = covered.partition_point(|s| s.end <= start);
    idx < covered.len() && covered[idx].start < end
}

fn starts_with_open_quote(input: &str, pos: usize) -> Option<OpenQuote> {
    let rest = input.get(pos..)?;
    if rest.starts_with('"') {
        Some(OpenQuote {
            q_idx: 0,
            open_len: 1,
            close: CloseQuote::Literal("\""),
        })
    } else if rest.starts_with('\'') {
        Some(OpenQuote {
            q_idx: 1,
            open_len: 1,
            close: CloseQuote::Literal("'"),
        })
    } else if rest.starts_with('`') {
        Some(OpenQuote {
            q_idx: 2,
            open_len: 1,
            close: CloseQuote::Literal("`"),
        })
    } else if rest.starts_with('\u{201C}') {
        Some(OpenQuote {
            q_idx: 3,
            open_len: '\u{201C}'.len_utf8(),
            close: CloseQuote::Literal("\u{201D}"),
        })
    } else if rest.starts_with('\u{2018}') {
        Some(OpenQuote {
            q_idx: 4,
            open_len: '\u{2018}'.len_utf8(),
            close: CloseQuote::Literal("\u{2019}"),
        })
    } else if rest.starts_with('\\') {
        let bytes = rest.as_bytes();
        let mut bs = 0usize;
        while bs < bytes.len() && bytes[bs] == b'\\' && bs < MAX_QUOTE_BACKSLASHES {
            bs += 1;
        }
        if bs > 0 && bs < bytes.len() {
            match bytes[bs] {
                b'"' => Some(OpenQuote {
                    q_idx: 5 + (bs - 1),
                    open_len: bs + 1,
                    close: CloseQuote::Escaped {
                        backslashes: bs,
                        quote: b'"',
                    },
                }),
                b'\'' => Some(OpenQuote {
                    q_idx: 5 + MAX_QUOTE_BACKSLASHES + (bs - 1),
                    open_len: bs + 1,
                    close: CloseQuote::Escaped {
                        backslashes: bs,
                        quote: b'\'',
                    },
                }),
                _ => None,
            }
        } else {
            None
        }
    } else {
        None
    }
}

fn find_closing_quote(
    input: &str,
    start: usize,
    close: &CloseQuote,
) -> Result<(usize, usize), usize> {
    let bytes = input.as_bytes();
    match *close {
        CloseQuote::Literal(close_str) => {
            let close_bytes = close_str.as_bytes();
            let mut k = start;
            while k < bytes.len() {
                let b = bytes[k];
                if b == b'\n' || b == b'\r' {
                    tick(k - start);
                    return Err(k);
                }
                if b == b'\\' && close_bytes.len() == 1 && k + 1 < bytes.len() {
                    let next_len = input[k + 1..].chars().next().map_or(0, char::len_utf8);
                    k += 1 + next_len;
                    continue;
                }
                if bytes[k..].starts_with(close_bytes) {
                    tick(k + close_bytes.len() - start);
                    return Ok((k, k + close_bytes.len()));
                }
                k += 1;
            }
            tick(bytes.len() - start);
            Err(bytes.len())
        }
        CloseQuote::Escaped { backslashes, quote } => {
            let mut k = start;
            while k < bytes.len() {
                let b = bytes[k];
                if b == b'\n' || b == b'\r' || b == quote {
                    tick(k - start);
                    return Err(k);
                }
                if b == b'\\' {
                    let bs_start = k;
                    while k < bytes.len() && bytes[k] == b'\\' {
                        k += 1;
                    }
                    let run = k - bs_start;
                    if k < bytes.len() && bytes[k] == quote {
                        if run == backslashes {
                            tick(k + 1 - start);
                            return Ok((bs_start, k + 1));
                        }
                        if run < backslashes {
                            tick(bs_start - start);
                            return Err(bs_start);
                        }
                        k += 1;
                        continue;
                    }
                    continue;
                }
                k += 1;
            }
            tick(bytes.len() - start);
            Err(bytes.len())
        }
    }
}

fn is_unquoted_stop_byte(b: u8) -> bool {
    b.is_ascii_whitespace()
        || b == b','
        || b == b';'
        || b == b')'
        || b == b'}'
        || b == b'"'
        || b == b'\''
        || b == b'`'
}

fn scan_unquoted_value(bytes: &[u8], start: usize, limit: usize) -> usize {
    let starts_redacted = bytes[start..limit].len() >= 9
        && bytes[start..start + 9].eq_ignore_ascii_case(b"[REDACTED");
    let mut k = start;
    let mut saw_redacted_close = false;
    while k < limit {
        let b = bytes[k];
        if is_unquoted_stop_byte(b) {
            break;
        }
        if b == b'\\'
            && (escape_len_at(bytes, k) > 0
                || (k + 1 < limit
                    && (bytes[k + 1] == b'"' || bytes[k + 1] == b'\'' || bytes[k + 1] == b'\\')))
        {
            break;
        }
        if b == b'[' {
            // Keep an exact emitted `[REDACTED:<rule>]` marker intact as one unit so
            // rescanning values like `password=a[REDACTED:pem_private_key]` never splits
            // the marker at `:` and leaves a stray `]`.
            if let Some(n) = exact_sentinel_len_at(bytes, k, limit) {
                if k == start {
                    saw_redacted_close = true;
                }
                k += n;
                continue;
            }
        }
        if b == b':' {
            // Allow `:` inside `[REDACTED:<rule>]` before its closing `]`.
            if starts_redacted && !saw_redacted_close {
                k += 1;
                continue;
            }
            break;
        }
        if b == b'=' {
            // Allow trailing base64 padding `=` or `==` only when immediately followed by
            // whitespace/punctuation/end-of-input (NEVER before an opening quote `="`, `='`,
            // `` =` ``, which is a `key="value"` assignment).
            let is_pad_delim =
                |c: u8| c.is_ascii_whitespace() || matches!(c, b',' | b';' | b')' | b'}' | b']');
            let next_ok = k + 1 >= limit
                || is_pad_delim(bytes[k + 1])
                || (bytes[k + 1] == b'=' && (k + 2 >= limit || is_pad_delim(bytes[k + 2])));
            if !next_ok {
                break;
            }
        }
        if b == b']' {
            if starts_redacted && !saw_redacted_close {
                saw_redacted_close = true;
                k += 1;
                continue;
            }
            break;
        }
        k += 1;
    }
    tick(k - start);
    k
}
