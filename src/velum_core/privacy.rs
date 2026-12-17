//! ReDoS-proof 3-pass linear-time privacy & secret redaction DFA.
//!
//! Pure `std` implementation with zero external crates and zero `unsafe` code.
//! Designed to be copied verbatim inside `velum_core/` into sibling crates.
//!
//! Architecture:
//! - Invisible-character projection: scans an invisible-stripped view while mapping
//!   matched spans back to exact original UTF-8 byte offsets, neutralizing zero-width
//!   and bidi character insertion attacks without corrupting benign Unicode text.
//! - Pass 1: DoS-bounded linear-time PEM private key block scanner.
//! - Pass 2: Deterministic single-pass O(N) prefix/byte scanner for 25 whole-secret rules.
//! - Pass 3: Context-aware assignment scanner with Shannon entropy thresholds,
//!   `#1794` anti-bypass guards (non-ASCII edge padding & `[REDACTED` prefix gluing),
//!   and benign placeholder / code / UUID false-positive guards.

use std::error::Error;
use std::fmt;

use super::unicode::{is_invisible, shannon_entropy};

/// Operating mode for [`redact`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyMode {
    /// Scan and replace detected secrets with `[REDACTED:<rule>]`.
    Redact,
    /// Scan and redact identical to [`PrivacyMode::Redact`], and set `rejected = true`
    /// whenever one or more findings are detected.
    Strict,
    /// Bypass scanning and return the input untouched.
    Off,
}

/// A single redacted secret span, indexed by UTF-8 byte offsets into the original input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactFinding {
    pub rule: String,
    pub start: usize,
    pub end: usize,
}

/// Result of running [`redact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactResult {
    pub text: String,
    pub findings: Vec<RedactFinding>,
    pub rejected: bool,
}

/// Fail-closed error returned when a safety or DoS budget is exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyError {
    pub message: String,
}

impl PrivacyError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for PrivacyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for PrivacyError {}

/// Static allowlist of exact rule names emitted by this module.
/// Used to preserve idempotency for `[REDACTED:<rule>]` while defeating `#1794`
/// `[REDACTED` prefix gluing and arbitrary `[REDACTED:<smuggled_secret>]` bypasses.
const KNOWN_RULES: &[&str] = &[
    "pem_private_key",
    "aws_access_key",
    "github_token",
    "gitlab_pat",
    "slack_token",
    "stripe_key",
    "openai_key",
    "anthropic_key",
    "google_api_key",
    "huggingface_token",
    "npm_token",
    "pypi_token",
    "twilio_key",
    "sendgrid_key",
    "jwt",
    "url_credentials",
    "discord_webhook",
    "discord_bot_token",
    "slack_webhook",
    "shopify_token",
    "linear_api_key",
    "supabase_secret",
    "bearer_token",
    "telegram_bot_token",
    "azure_storage_key",
    "hashicorp_vault_token",
    "context_password",
    "context_token",
    "context_secret",
    "context_key",
];

#[derive(Debug, Clone)]
struct Span {
    start: usize,
    end: usize,
    rule: &'static str,
}

/// Invisible-stripped projection of `input` with O(1) mapping back to original byte spans.
enum CleanView<'a> {
    Borrowed(&'a str),
    Stripped {
        text: String,
        orig_byte_of: Vec<usize>,
    },
}

impl<'a> CleanView<'a> {
    fn build(input: &'a str) -> Self {
        let has_invisible = if input.is_ascii() {
            input
                .bytes()
                .any(|b| (b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r') || b == 0x7F)
        } else {
            input.chars().any(is_invisible)
        };
        if !has_invisible {
            return CleanView::Borrowed(input);
        }

        let mut text = String::with_capacity(input.len());
        let mut orig_byte_of = Vec::with_capacity(input.len());
        for (byte_idx, ch) in input.char_indices() {
            if !is_invisible(ch) {
                text.push(ch);
                let len = ch.len_utf8();
                for k in 0..len {
                    orig_byte_of.push(byte_idx + k);
                }
            }
        }
        CleanView::Stripped { text, orig_byte_of }
    }

    fn as_str(&self) -> &str {
        match self {
            CleanView::Borrowed(s) => s,
            CleanView::Stripped { text, .. } => text.as_str(),
        }
    }

    /// Map a non-empty UTF-8 span `[start, end)` in the clean view back to original byte offsets.
    fn map_span(&self, start: usize, end: usize) -> (usize, usize) {
        match self {
            CleanView::Borrowed(_) => (start, end),
            CleanView::Stripped { orig_byte_of, .. } => {
                debug_assert!(start < end && end <= orig_byte_of.len());
                let orig_start = orig_byte_of[start];
                let orig_end = orig_byte_of[end - 1] + 1;
                (orig_start, orig_end)
            }
        }
    }
}

/// How many times [`redact`] scans its own output before it gives up settling.
///
/// One extra scan is the normal case (it confirms that nothing is left). More are needed
/// only when a replacement uncovers a new match beside it; each such round covers more of
/// the input, so the loop ends long before this bound on any input seen so far.
const MAX_SETTLE_ROUNDS: usize = 8;

/// A span of the original input that is replaced by `[REDACTED:<rule>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Applied {
    start: usize,
    end: usize,
    rule: &'static str,
}

/// Redact secrets from `input`.
///
/// - [`PrivacyMode::Off`] returns `input` untouched with empty findings and `rejected = false`.
/// - [`PrivacyMode::Redact`] replaces every detected secret with `[REDACTED:<rule>]`.
/// - [`PrivacyMode::Strict`] performs the same redaction (so callers never leak secrets even
///   if they log `result.text`) and sets `rejected = !findings.is_empty()`.
/// - Fails closed with [`PrivacyError`] if the Pass 1 PEM scan budget is exceeded.
///
/// The three passes run once over the input. When they find something, the redacted text
/// is scanned again, and anything a replacement uncovered is redacted too, until a scan
/// finds nothing more (at most [`MAX_SETTLE_ROUNDS`] scans). The result is therefore text
/// that the scanner itself leaves unchanged: `redact(redact(x).text).text == redact(x).text`.
/// Findings are byte spans of the original `input`.
pub fn redact(input: &str, mode: PrivacyMode) -> Result<RedactResult, PrivacyError> {
    if mode == PrivacyMode::Off {
        return Ok(RedactResult {
            text: input.to_string(),
            findings: Vec::new(),
            rejected: false,
        });
    }

    let mut spans = scan_once(input)?;
    if spans.is_empty() {
        return Ok(RedactResult {
            text: input.to_string(),
            findings: Vec::new(),
            rejected: false,
        });
    }

    let mut text = apply_spans(input, &spans);
    for _ in 0..MAX_SETTLE_ROUNDS {
        let again = scan_once(&text)?;
        if again.is_empty() {
            break;
        }
        let merged = merge_spans(&spans, map_to_original(&spans, &again));
        if merged == spans {
            break;
        }
        spans = merged;
        text = apply_spans(input, &spans);
    }

    let findings: Vec<RedactFinding> = spans
        .iter()
        .map(|s| RedactFinding {
            rule: s.rule.to_string(),
            start: s.start,
            end: s.end,
        })
        .collect();
    let rejected = mode == PrivacyMode::Strict && !findings.is_empty();
    Ok(RedactResult {
        text,
        findings,
        rejected,
    })
}

/// One run of the three passes over `input`: sorted, non-overlapping spans in `input`'s
/// own byte offsets, each on UTF-8 character boundaries.
fn scan_once(input: &str) -> Result<Vec<Applied>, PrivacyError> {
    let view = CleanView::build(input);
    let clean = view.as_str();
    tick(input.len());
    let pem_budget = input
        .len()
        .saturating_mul(16)
        .saturating_add(4 * 1024 * 1024);

    // Pass 1: DoS-bounded PEM private key scanner.
    let mut spans = scan_pem_with_budget(clean, pem_budget)?;

    // Pass 2: 25 deterministic whole-secret token scanners, skipping Pass 1 spans.
    let p2 = scan_whole_secrets(clean, &spans);
    spans.extend(p2);
    spans.sort_by_key(|s| (s.start, s.end));

    // Pass 3: Context-aware assignment scanner with entropy & #1794 guards.
    let p3 = scan_context_assignments(clean, &spans);
    spans.extend(p3);
    spans.sort_by_key(|s| (s.start, s.end));

    // Defensive dedup / non-overlap guarantee (Pass 1 > Pass 2 > Pass 3 already ensured).
    let mut out: Vec<Applied> = Vec::with_capacity(spans.len());
    for span in spans {
        if span.start >= span.end {
            continue;
        }
        let (orig_start, orig_end) = view.map_span(span.start, span.end);
        if orig_end > input.len() || orig_start >= orig_end {
            continue;
        }
        if let Some(prev) = out.last() {
            if orig_start < prev.end {
                continue;
            }
        }
        out.push(Applied {
            start: orig_start,
            end: orig_end,
            rule: span.rule,
        });
    }
    Ok(out)
}

/// `input` with every span replaced by its `[REDACTED:<rule>]` marker.
fn apply_spans(input: &str, spans: &[Applied]) -> String {
    tick(input.len());
    let mut out = String::with_capacity(input.len() + spans.len() * 24);
    let mut cursor = 0usize;
    for span in spans {
        out.push_str(&input[cursor..span.start]);
        out.push_str("[REDACTED:");
        out.push_str(span.rule);
        out.push(']');
        cursor = span.end;
    }
    out.push_str(&input[cursor..]);
    out
}

/// Translate spans found in `apply_spans(input, base)` back to offsets of `input`.
///
/// A found span that touches a marker takes in the whole original span behind that marker,
/// so a later match never leaves half of an earlier one in the text. Both lists are sorted
/// and free of overlaps, so one forward walk maps them all.
fn map_to_original(base: &[Applied], found: &[Applied]) -> Vec<Applied> {
    tick(base.len() + found.len());
    // The redacted text as pieces: (start in redacted text, end in redacted text,
    // start in original, end in original, is a marker).
    let mut pieces: Vec<(usize, usize, usize, usize, bool)> = Vec::with_capacity(base.len() * 2 + 1);
    let mut out_pos = 0usize;
    let mut orig_pos = 0usize;
    for b in base {
        if b.start > orig_pos {
            let len = b.start - orig_pos;
            pieces.push((out_pos, out_pos + len, orig_pos, b.start, false));
            out_pos += len;
        }
        let marker_len = "[REDACTED:".len() + b.rule.len() + 1;
        pieces.push((out_pos, out_pos + marker_len, b.start, b.end, true));
        out_pos += marker_len;
        orig_pos = b.end;
    }
    // Everything after the last marker is plain text of unknown length.
    pieces.push((out_pos, usize::MAX, orig_pos, usize::MAX, false));

    let mut mapped = Vec::with_capacity(found.len());
    let mut pi = 0usize;
    for f in found {
        if f.start >= f.end {
            continue;
        }
        while pieces[pi].1 <= f.start {
            pi += 1;
        }
        let (p_out, _, p_orig, _, p_marker) = pieces[pi];
        let orig_start = if p_marker {
            p_orig
        } else {
            p_orig + (f.start - p_out)
        };
        while pieces[pi].1 < f.end {
            pi += 1;
        }
        let (e_out, _, e_orig, e_orig_end, e_marker) = pieces[pi];
        let orig_end = if e_marker {
            e_orig_end
        } else {
            e_orig + (f.end - e_out)
        };
        mapped.push(Applied {
            start: orig_start,
            end: orig_end,
            rule: f.rule,
        });
    }
    mapped
}

/// Union of the spans already applied and the newly found ones (both sorted, in original
/// offsets). A new span replaces every earlier span it overlaps and keeps its own rule name.
fn merge_spans(base: &[Applied], found: Vec<Applied>) -> Vec<Applied> {
    fn push_flat(out: &mut Vec<Applied>, s: Applied) {
        match out.last_mut() {
            Some(prev) if s.start < prev.end => prev.end = prev.end.max(s.end),
            _ => out.push(s),
        }
    }
    tick(base.len() + found.len());
    let mut out: Vec<Applied> = Vec::with_capacity(base.len() + found.len());
    let mut bi = 0usize;
    for mut n in found {
        if n.start >= n.end {
            continue;
        }
        while bi < base.len() && base[bi].end <= n.start {
            push_flat(&mut out, base[bi].clone());
            bi += 1;
        }
        while bi < base.len() && base[bi].start < n.end {
            n.start = n.start.min(base[bi].start);
            n.end = n.end.max(base[bi].end);
            bi += 1;
        }
        push_flat(&mut out, n);
    }
    while bi < base.len() {
        push_flat(&mut out, base[bi].clone());
        bi += 1;
    }
    out
}

/// Work counter for the tests that bound running time by work done (never compiled into
/// a release build).
#[cfg(test)]
thread_local! {
    static WORK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Count `n` units of scanning work. Does nothing outside tests.
#[inline(always)]
fn tick(_n: usize) {
    #[cfg(test)]
    WORK.with(|w| w.set(w.get() + _n as u64));
}

/// Sanitize a user/display label: strips ASCII control characters and invisible Unicode
/// characters, replaces newlines/tabs with a single space, trims, and caps at 256 chars.
pub fn sanitize_label(input: &str) -> String {
    let mut buf = String::with_capacity(input.len().min(256));
    let mut last_was_ws_replacement = false;

    for ch in input.chars() {
        if ch == '\n' || ch == '\r' || ch == '\t' {
            if !last_was_ws_replacement {
                buf.push(' ');
                last_was_ws_replacement = true;
            }
            continue;
        }
        last_was_ws_replacement = false;
        if ch.is_ascii_control() || ch.is_control() || is_invisible(ch) {
            continue;
        }
        buf.push(ch);
    }

    let trimmed = buf.trim();
    if trimmed.chars().count() <= 256 {
        trimmed.to_string()
    } else {
        trimmed.chars().take(256).collect()
    }
}

// ============================================================================
// Pass 1: DoS-Bounded Linear-Time PEM Private Key Scanner
// ============================================================================

const PEM_BEGIN_PREFIX: &[u8] = b"-----BEGIN ";
const PEM_END_PREFIX: &[u8] = b"-----END ";
const PEM_DASHES: &[u8] = b"-----";
const MAX_PEM_LABEL_LEN: usize = 64;

/// Most backslashes read in front of one quote (`\\\\\\\"` is a quote escaped three times).
const MAX_QUOTE_BACKSLASHES: usize = 7;

fn scan_pem_with_budget(input: &str, budget: usize) -> Result<Vec<Span>, PrivacyError> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut i = 0usize;
    let mut steps = 0usize;

    while i < len {
        // Fast-forward to the next `-` byte without losing exact byte-step DoS accounting.
        let rel = match bytes[i..].iter().position(|&b| b == b'-') {
            Some(r) => r,
            None => {
                steps = steps.saturating_add(len - i);
                if steps > budget {
                    return Err(PrivacyError::new(
                        "PEM private key scanner exceeded DoS step budget",
                    ));
                }
                break;
            }
        };
        steps = steps.saturating_add(rel + 1);
        if steps > budget {
            return Err(PrivacyError::new(
                "PEM private key scanner exceeded DoS step budget",
            ));
        }
        i += rel;

        if bytes[i..].starts_with(PEM_BEGIN_PREFIX) {
            if let Some((label, header_end)) = parse_pem_private_key_header(bytes, i) {
                steps = steps.saturating_add(header_end - i);
                if steps > budget {
                    return Err(PrivacyError::new(
                        "PEM private key scanner exceeded DoS step budget",
                    ));
                }
                // Linearly scan forward for matching `-----END <label>-----` without backtracking.
                let mut j = header_end;
                let mut body_end = header_end;
                let mut in_contiguous_body = true;
                let mut matched_end: Option<usize> = None;
                let mut next_begin: Option<usize> = None;

                while j < len {
                    steps = steps.saturating_add(1);
                    if steps > budget {
                        return Err(PrivacyError::new(
                            "PEM private key scanner exceeded DoS step budget",
                        ));
                    }

                    if bytes[j] == b'-' {
                        if let Some(end_after) = match_pem_end_marker(bytes, j, label) {
                            steps = steps.saturating_add(end_after - j);
                            if steps > budget {
                                return Err(PrivacyError::new(
                                    "PEM private key scanner exceeded DoS step budget",
                                ));
                            }
                            matched_end = Some(end_after);
                            break;
                        }
                        if bytes[j..].starts_with(PEM_BEGIN_PREFIX)
                            && parse_pem_private_key_header(bytes, j).is_some()
                        {
                            next_begin = Some(j);
                            break;
                        }
                    }

                    if in_contiguous_body {
                        // Advance `body_end` over plausible PEM body lines or escaped `\n` runs
                        // so truncated / unclosed private keys still get redacted completely.
                        let line_end = find_line_end(bytes, j);
                        let line = &bytes[j..line_end];
                        steps = steps.saturating_add(line.len());
                        if steps > budget {
                            return Err(PrivacyError::new(
                                "PEM private key scanner exceeded DoS step budget",
                            ));
                        }
                        if is_pem_body_fragment(line) {
                            // Trim trailing CR/LF from redacted extent when unclosed.
                            let trimmed_end = trim_trailing_crlf(bytes, line_end);
                            if trimmed_end > body_end {
                                body_end = trimmed_end;
                            }
                            j = line_end;
                            continue;
                        } else {
                            in_contiguous_body = false;
                        }
                    }

                    j += 1;
                }

                if let Some(end_pos) = matched_end {
                    spans.push(Span {
                        start: i,
                        end: end_pos,
                        rule: "pem_private_key",
                    });
                    i = end_pos;
                    continue;
                } else if let Some(nb) = next_begin {
                    // Unclosed PEM private key followed by another BEGIN: fail closed by redacting
                    // the unclosed block and immediately continuing at the next BEGIN (no backtrack).
                    spans.push(Span {
                        start: i,
                        end: body_end.max(header_end),
                        rule: "pem_private_key",
                    });
                    i = nb;
                    continue;
                } else {
                    // Unclosed PEM private key reaching EOF: redact header + contiguous key body.
                    spans.push(Span {
                        start: i,
                        end: body_end.max(header_end),
                        rule: "pem_private_key",
                    });
                    break;
                }
            }
        }

        i += 1;
    }

    tick(steps);
    Ok(spans)
}

/// Parse `-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----` at `pos`.
/// Returns `(label_slice, end_offset_after_closing_dashes)`.
fn parse_pem_private_key_header(bytes: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let label_start = pos + PEM_BEGIN_PREFIX.len();
    let max_end = bytes.len().min(label_start + MAX_PEM_LABEL_LEN);
    let mut k = label_start;
    while k < max_end {
        let b = bytes[k];
        if b == b'-' {
            if bytes[k..].starts_with(PEM_DASHES) {
                let label = &bytes[label_start..k];
                if contains_subslice(label, b"PRIVATE KEY") {
                    return Some((label, k + PEM_DASHES.len()));
                }
            }
            return None;
        }
        if !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ') {
            return None;
        }
        k += 1;
    }
    None
}

fn match_pem_end_marker(bytes: &[u8], pos: usize, label: &[u8]) -> Option<usize> {
    if !bytes[pos..].starts_with(PEM_END_PREFIX) {
        return None;
    }
    let after_prefix = pos + PEM_END_PREFIX.len();
    let after_label = after_prefix + label.len();
    if after_label + PEM_DASHES.len() > bytes.len() {
        return None;
    }
    if &bytes[after_prefix..after_label] == label
        && &bytes[after_label..after_label + PEM_DASHES.len()] == PEM_DASHES
    {
        Some(after_label + PEM_DASHES.len())
    } else {
        None
    }
}

fn find_line_end(bytes: &[u8], start: usize) -> usize {
    let mut k = start;
    while k < bytes.len() {
        if bytes[k] == b'\n' {
            return k + 1;
        }
        k += 1;
    }
    bytes.len()
}

fn trim_trailing_crlf(bytes: &[u8], mut end: usize) -> usize {
    while end > 0 && (bytes[end - 1] == b'\n' || bytes[end - 1] == b'\r') {
        end -= 1;
    }
    end
}

fn is_pem_body_fragment(line: &[u8]) -> bool {
    let mut s = line;
    while let Some(&last) = s.last() {
        if last == b'\n' || last == b'\r' || last == b' ' || last == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    while let Some(&first) = s.first() {
        if first == b' ' || first == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    if s.is_empty() {
        return true;
    }
    // PEM / PGP armor headers like `Proc-Type: 4,ENCRYPTED`, `DEK-Info: ...`, `Version: ...`
    if s.starts_with(b"Proc-Type:")
        || s.starts_with(b"DEK-Info:")
        || s.starts_with(b"Version:")
        || s.starts_with(b"Comment:")
        || s.starts_with(b"Charset:")
        || s.starts_with(b"Hash:")
    {
        return true;
    }
    // Allow base64 characters and escaped `\n` / `\r` inside single-line JSON strings,
    // stopping at quotes or unrelated prose.
    let mut k = 0usize;
    let mut has_b64 = false;
    while k < s.len() {
        let b = s[k];
        if b == b'\\' && k + 1 < s.len() && (s[k + 1] == b'n' || s[k + 1] == b'r') {
            k += 2;
            continue;
        }
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' {
            has_b64 = true;
            k += 1;
            continue;
        }
        return false;
    }
    has_b64
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

// ============================================================================
// Pass 2: 25 Whole-Secret Token Rules (Deterministic O(N) Byte Scanner)
// ============================================================================

fn scan_whole_secrets(input: &str, covered: &[Span]) -> Vec<Span> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut cov_idx = 0usize;
    let mut i = 0usize;

    while i < len {
        while cov_idx < covered.len() && covered[cov_idx].end <= i {
            cov_idx += 1;
        }
        if cov_idx < covered.len() && i >= covered[cov_idx].start {
            i = covered[cov_idx].end;
            continue;
        }
        let limit = if cov_idx < covered.len() {
            covered[cov_idx].start
        } else {
            len
        };

        tick(1);
        if let Some((span, advance_to)) = try_match_pass2(bytes, i, limit) {
            if span.start < span.end && span.end <= limit {
                spans.push(span);
                i = advance_to.max(i + 1);
                continue;
            }
        }
        i += 1;
    }

    spans
}

/// Dispatch at byte `i` within `[0, limit)`. Returns `Some((matched_span, next_cursor))`.
fn try_match_pass2(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    let slice = &bytes[i..limit];
    let b = slice[0];

    match b {
        b'A' => {
            if slice.len() >= 2 {
                match slice[1] {
                    b'K' | b'S' | b'B' => {
                        // 1. AWS Access Key ID (AKIA/ASIA/ABIA)
                        if let Some(m) = match_aws_key(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'C' => {
                        // 1. AWS ACCA, 12. Twilio AC, 23. Azure ACCOUNTKEY=
                        if let Some(m) = match_aws_key(bytes, i, limit)
                            .or_else(|| match_azure_account_key(bytes, i, limit))
                            .or_else(|| match_twilio_key(bytes, i, limit))
                        {
                            return Some(m);
                        }
                    }
                    b'I' => {
                        // 8. Google API key (AIza)
                        if let Some(m) = match_google_api_key(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'c' => {
                        // 23. Azure connection string AccountKey=...
                        if let Some(m) = match_azure_account_key(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'u' | b'U' => {
                        // 21. Authorization: Bearer ...
                        if let Some(m) = match_authorization_bearer(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'm' | b'M' => {
                        // 15. Uppercase AMQP URL
                        if let Some(m) = match_url_credentials(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    _ => {}
                }
            }
        }
        b'a' => {
            if slice.len() >= 2 {
                match slice[1] {
                    b'c' | b'C' => {
                        if let Some(m) = match_azure_account_key(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'u' | b'U' => {
                        if let Some(m) = match_authorization_bearer(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'm' | b'M' => {
                        if let Some(m) = match_url_credentials(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    _ => {}
                }
            }
        }
        b'g' => {
            // 2. GitHub tokens
            if let Some(m) = match_github_token(bytes, i, limit) {
                return Some(m);
            }
            // 3. GitLab PAT
            if let Some(m) = match_gitlab_pat(bytes, i, limit) {
                return Some(m);
            }
        }
        b'x' => {
            // 4. Slack tokens
            if let Some(m) = match_slack_token(bytes, i, limit) {
                return Some(m);
            }
        }
        b's' => {
            if slice.len() >= 2 {
                match slice[1] {
                    b'k' => {
                        // 5. Stripe sk_live_, 7. Anthropic sk-ant- (before OpenAI), 6. OpenAI sk-*
                        if let Some(m) = match_stripe_key(bytes, i, limit)
                            .or_else(|| match_anthropic_key(bytes, i, limit))
                            .or_else(|| match_openai_key(bytes, i, limit))
                        {
                            return Some(m);
                        }
                    }
                    b'h' => {
                        // 18. Shopify tokens
                        if let Some(m) = match_shopify_token(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'b' => {
                        // 20. Supabase secrets
                        if let Some(m) = match_supabase_secret(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    _ => {}
                }
            }
        }
        b'r' => {
            if slice.len() >= 2 {
                match slice[1] {
                    b'k' => {
                        if let Some(m) = match_stripe_key(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'e' | b'E' => {
                        if let Some(m) = match_url_credentials(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    _ => {}
                }
            }
        }
        b'p' => {
            if slice.len() >= 2 {
                match slice[1] {
                    b'k' => {
                        if let Some(m) = match_stripe_key(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'y' => {
                        // 11. PyPI tokens
                        if let Some(m) = match_pypi_token(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'o' | b'O' => {
                        if let Some(m) = match_url_credentials(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    _ => {}
                }
            }
        }
        b'w' => {
            if slice.len() >= 2 && slice[1] == b'h' {
                if let Some(m) = match_stripe_key(bytes, i, limit) {
                    return Some(m);
                }
            }
        }
        b'h' => {
            if slice.len() >= 2 {
                match slice[1] {
                    b'f' => {
                        // 9. HuggingFace tokens
                        if let Some(m) = match_huggingface_token(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b'v' => {
                        // 24. HashiCorp Vault tokens
                        if let Some(m) = match_vault_token(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    b't' | b'T' => {
                        // 16. Discord webhook, 17. Slack webhook, 15. HTTP/HTTPS URL creds
                        if slice.len() > 20 && slice[4..8].eq_ignore_ascii_case(b"s://") {
                            if let Some(m) = match_discord_webhook(bytes, i, limit)
                                .or_else(|| match_slack_webhook(bytes, i, limit))
                            {
                                return Some(m);
                            }
                        }
                        if let Some(m) = match_url_credentials(bytes, i, limit) {
                            return Some(m);
                        }
                    }
                    _ => {}
                }
            }
        }
        b'n' => {
            // 10. npm tokens
            if let Some(m) = match_npm_token(bytes, i, limit) {
                return Some(m);
            }
        }
        b'S' => {
            // 13. SendGrid key
            if let Some(m) = match_sendgrid_key(bytes, i, limit) {
                return Some(m);
            }
            // 12. Twilio SK key (with twilio context)
            if let Some(m) = match_twilio_key(bytes, i, limit) {
                return Some(m);
            }
        }
        b'e' => {
            // 14. JWT
            if let Some(m) = match_jwt(bytes, i, limit) {
                return Some(m);
            }
        }
        b'l' => {
            // 19. Linear API key
            if let Some(m) = match_linear_key(bytes, i, limit) {
                return Some(m);
            }
        }
        b'm' => {
            // 15. mysql://, mongodb://, mongodb+srv://
            if let Some(m) = match_url_credentials(bytes, i, limit) {
                return Some(m);
            }
        }
        b'H' | b'P' | b'R' => {
            // Case-insensitive URL schemes & webhooks
            if let Some(m) = match_discord_webhook(bytes, i, limit) {
                return Some(m);
            }
            if let Some(m) = match_slack_webhook(bytes, i, limit) {
                return Some(m);
            }
            if let Some(m) = match_url_credentials(bytes, i, limit) {
                return Some(m);
            }
        }
        b'M' => {
            if let Some(m) = match_url_credentials(bytes, i, limit) {
                return Some(m);
            }
            // 16b. Discord bot token
            if let Some(m) = match_discord_bot_token(bytes, i, limit) {
                return Some(m);
            }
        }
        b'N' | b'O' => {
            // 16b. Discord bot token
            if let Some(m) = match_discord_bot_token(bytes, i, limit) {
                return Some(m);
            }
        }
        b'0'..=b'9' => {
            // 22. Telegram bot token
            if let Some(m) = match_telegram_bot_token(bytes, i, limit) {
                return Some(m);
            }
        }
        _ => {}
    }

    None
}

/// Check if a standalone secret token (excluding `Authorization:` / URLs) starts at `i`.
/// Used inside `match_authorization_bearer` so `Authorization: Bearer ghp_...` reports
/// the specific token rule when applicable.
fn try_match_specific_token_at(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    let slice = &bytes[i..limit];
    if slice.is_empty() {
        return None;
    }
    match slice[0] {
        b'A' => match_aws_key(bytes, i, limit).or_else(|| match_google_api_key(bytes, i, limit)),
        b'g' => match_github_token(bytes, i, limit).or_else(|| match_gitlab_pat(bytes, i, limit)),
        b'x' => match_slack_token(bytes, i, limit),
        b's' => match_stripe_key(bytes, i, limit)
            .or_else(|| match_anthropic_key(bytes, i, limit))
            .or_else(|| match_openai_key(bytes, i, limit))
            .or_else(|| match_shopify_token(bytes, i, limit))
            .or_else(|| match_supabase_secret(bytes, i, limit)),
        b'r' | b'w' => match_stripe_key(bytes, i, limit),
        b'p' => match_stripe_key(bytes, i, limit).or_else(|| match_pypi_token(bytes, i, limit)),
        b'h' => {
            match_huggingface_token(bytes, i, limit).or_else(|| match_vault_token(bytes, i, limit))
        }
        b'n' => match_npm_token(bytes, i, limit),
        b'S' => match_sendgrid_key(bytes, i, limit),
        b'e' => match_jwt(bytes, i, limit),
        b'l' => match_linear_key(bytes, i, limit),
        b'M' | b'N' | b'O' => match_discord_bot_token(bytes, i, limit),
        b'0'..=b'9' => match_telegram_bot_token(bytes, i, limit),
        _ => None,
    }
}

/// Fast zero-allocation Shannon entropy for ASCII strings, falling back to
/// `super::unicode::shannon_entropy` for non-ASCII inputs.
fn fast_shannon_entropy(s: &str) -> f64 {
    if !s.is_ascii() {
        return shannon_entropy(s);
    }
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 128];
    let mut seen = [0u8; 128];
    let mut seen_len = 0usize;
    for &b in bytes {
        let idx = b as usize;
        if counts[idx] == 0 {
            seen[seen_len] = b;
            seen_len += 1;
        }
        counts[idx] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0_f64;
    for &b in &seen[..seen_len] {
        let p = (counts[b as usize] as f64) / total;
        entropy -= p * p.log2();
    }
    if entropy <= 0.0 {
        0.0
    } else {
        entropy
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Length in bytes of a backslash or percent escape that ends exactly at `pos`, or 0.
///
/// Recognised: `\n` and the other one-letter escapes (`a b e f n r t v`), octal `\0` to
/// `\377`, `\xHH`, `\uHHHH`, `\UHHHHHHHH`, and URL `%HH`. Text that arrives inside a JSON
/// string, a log line or a URL carries its line breaks and separators in this form, and the
/// last letter or digit of the escape is not part of the word that follows it. The number
/// of backslashes before the escape is not counted: text escaped twice (`\\n`) is read the
/// same way.
fn escape_len_before(bytes: &[u8], pos: usize) -> usize {
    let hex = |from: usize, to: usize| bytes[from..to].iter().all(u8::is_ascii_hexdigit);
    if pos >= 3 && bytes[pos - 3] == b'%' && hex(pos - 2, pos) {
        return 3;
    }
    if pos >= 2
        && bytes[pos - 2] == b'\\'
        && matches!(
            bytes[pos - 1],
            b'a' | b'b' | b'e' | b'f' | b'n' | b'r' | b't' | b'v'
        )
    {
        return 2;
    }
    for digits in 1..=3usize {
        if pos > digits
            && bytes[pos - digits - 1] == b'\\'
            && bytes[pos - digits..pos]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            return digits + 1;
        }
    }
    if pos >= 4
        && bytes[pos - 4] == b'\\'
        && (bytes[pos - 3] == b'x' || bytes[pos - 3] == b'X')
        && hex(pos - 2, pos)
    {
        return 4;
    }
    if pos >= 6 && bytes[pos - 6] == b'\\' && bytes[pos - 5] == b'u' && hex(pos - 4, pos) {
        return 6;
    }
    if pos >= 10 && bytes[pos - 10] == b'\\' && bytes[pos - 9] == b'U' && hex(pos - 8, pos) {
        return 10;
    }
    0
}

/// True when the byte before `pos` cannot be the tail of a longer word: the start of the
/// input, a byte for which `joins` is false, the end of an escape sequence, or a
/// `[REDACTED` prefix glued on to hide a token (#1794).
fn starts_new_word(bytes: &[u8], pos: usize, joins: fn(u8) -> bool) -> bool {
    pos == 0
        || !joins(bytes[pos - 1])
        || escape_len_before(bytes, pos) > 0
        || is_redacted_glued_before(bytes, pos)
}

fn is_left_boundary(bytes: &[u8], pos: usize) -> bool {
    starts_new_word(bytes, pos, is_ident_byte)
}

fn is_left_boundary_no_dash(bytes: &[u8], pos: usize) -> bool {
    starts_new_word(bytes, pos, |b| is_ident_byte(b) || b == b'-')
}

fn is_left_boundary_no_dot(bytes: &[u8], pos: usize) -> bool {
    starts_new_word(bytes, pos, |b| is_ident_byte(b) || b == b'.' || b == b'-')
}

/// Left edge for the rules that start at a keyword or URL scheme (`https://`,
/// `Authorization`, `AccountKey=`): the previous byte may be anything that does not continue
/// a word, or the end of an escape sequence.
fn follows_word_byte(bytes: &[u8], pos: usize, joins: fn(u8) -> bool) -> bool {
    pos > 0 && joins(bytes[pos - 1]) && escape_len_before(bytes, pos) == 0
}

/// Length of an exact marker this module writes (`[REDACTED]` or `[REDACTED:<known rule>]`)
/// that starts at `pos`, if there is one.
fn exact_sentinel_len_at(bytes: &[u8], pos: usize, limit: usize) -> Option<usize> {
    let rest = &bytes[pos..limit];
    if !rest.starts_with(b"[REDACTED") {
        return None;
    }
    if rest.len() >= 10 && rest[9] == b']' {
        return Some(10);
    }
    if rest.len() < 11 || rest[9] != b':' {
        return None;
    }
    // The longest rule name is well under 32 bytes.
    let close = rest[10..rest.len().min(10 + 32)]
        .iter()
        .position(|&b| b == b']')?;
    let rule = std::str::from_utf8(&rest[10..10 + close]).ok()?;
    if KNOWN_RULES.contains(&rule) {
        Some(10 + close + 1)
    } else {
        None
    }
}

/// Skip an optional quote at `pos`, with any backslashes that escape it (`"`, `'`, `\"`,
/// `\\\"`). Returns the position after it, or `pos` when there is no quote.
fn skip_optional_quote(bytes: &[u8], pos: usize, limit: usize) -> usize {
    let mut k = pos;
    while k < limit && bytes[k] == b'\\' && k - pos < MAX_QUOTE_BACKSLASHES {
        k += 1;
    }
    if k < limit && (bytes[k] == b'"' || bytes[k] == b'\'') {
        k + 1
    } else {
        pos
    }
}

fn is_redacted_glued_before(bytes: &[u8], pos: usize) -> bool {
    if pos >= 9 && bytes[pos - 9..pos].eq_ignore_ascii_case(b"[REDACTED") {
        return true;
    }
    if pos >= 10
        && (bytes[pos - 1] == b'_' || bytes[pos - 1] == b':' || bytes[pos - 1] == b'-')
        && bytes[pos - 10..pos - 1].eq_ignore_ascii_case(b"[REDACTED")
    {
        return true;
    }
    false
}

fn is_right_ident_boundary(bytes: &[u8], end: usize, limit: usize) -> bool {
    end >= limit || !is_ident_byte(bytes[end])
}

fn scan_while(bytes: &[u8], start: usize, limit: usize, pred: fn(u8) -> bool) -> usize {
    let mut k = start;
    while k < limit && pred(bytes[k]) {
        k += 1;
    }
    tick(k - start);
    k
}

fn is_token_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_token_alnum_under(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_token_alnum_dash(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

fn is_token_b64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_aws_base32(b: u8) -> bool {
    b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)
}

fn is_repeated_char(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    let first = bytes[0];
    bytes.iter().all(|&b| b == first)
}

// Rule 1: AWS Access Key ID (AKIA/ASIA/ABIA/ACCA + 16 [A-Z2-7])
fn match_aws_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) || i + 20 > limit {
        return None;
    }
    let pfx = &bytes[i..i + 4];
    if pfx != b"AKIA" && pfx != b"ASIA" && pfx != b"ABIA" && pfx != b"ACCA" {
        return None;
    }
    let rest = &bytes[i + 4..i + 20];
    if !rest.iter().all(|&b| is_aws_base32(b)) {
        return None;
    }
    let end = i + 20;
    if !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "aws_access_key",
        },
        end,
    ))
}

// Rule 2: GitHub tokens (ghp_, gho_, ghu_, ghs_, ghr_, github_pat_)
fn match_github_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    let pfx_len = if s.starts_with(b"github_pat_") {
        11
    } else if s.starts_with(b"ghp_")
        || s.starts_with(b"gho_")
        || s.starts_with(b"ghu_")
        || s.starts_with(b"ghs_")
        || s.starts_with(b"ghr_")
    {
        4
    } else {
        return None;
    };
    let end = scan_while(bytes, i + pfx_len, limit, is_token_alnum_under);
    let body = &bytes[i + pfx_len..end];
    if body.len() < 20 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "github_token",
        },
        end,
    ))
}

// Rule 3: GitLab PAT (glpat-)
fn match_gitlab_pat(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dash(bytes, i) || !bytes[i..limit].starts_with(b"glpat-") {
        return None;
    }
    let end = scan_while(bytes, i + 6, limit, is_token_b64url);
    let body = &bytes[i + 6..end];
    if body.len() < 20 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "gitlab_pat",
        },
        end,
    ))
}

// Rule 4: Slack tokens (xoxb-, xoxp-, xoxa-, xoxr-, xoxs-, xapp-)
fn match_slack_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dash(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    if !(s.starts_with(b"xoxb-")
        || s.starts_with(b"xoxp-")
        || s.starts_with(b"xoxa-")
        || s.starts_with(b"xoxr-")
        || s.starts_with(b"xoxs-")
        || s.starts_with(b"xapp-"))
    {
        return None;
    }
    let end = scan_while(bytes, i + 5, limit, is_token_alnum_dash);
    let body = &bytes[i + 5..end];
    if body.len() < 16 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "slack_token",
        },
        end,
    ))
}

// Rule 5: Stripe live/webhook keys (sk_live_, rk_live_, pk_live_, whsec_)
fn match_stripe_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    let pfx_len =
        if s.starts_with(b"sk_live_") || s.starts_with(b"rk_live_") || s.starts_with(b"pk_live_") {
            8
        } else if s.starts_with(b"whsec_") {
            6
        } else {
            return None;
        };
    let end = scan_while(bytes, i + pfx_len, limit, is_token_alnum);
    let body = &bytes[i + pfx_len..end];
    if body.len() < 16 || is_repeated_char(body) || !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "stripe_key",
        },
        end,
    ))
}

// Rule 7: Anthropic keys (sk-ant-)
fn match_anthropic_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dash(bytes, i) || !bytes[i..limit].starts_with(b"sk-ant-") {
        return None;
    }
    let end = scan_while(bytes, i + 7, limit, is_token_b64url);
    let body = &bytes[i + 7..end];
    if body.len() < 20 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "anthropic_key",
        },
        end,
    ))
}

// Rule 6: OpenAI keys (sk-proj-, sk-svcacct-, sk- + >=20 alnum)
fn match_openai_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dash(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    if s.starts_with(b"sk-ant-") {
        return None;
    }
    if s.starts_with(b"sk-proj-") {
        let end = scan_while(bytes, i + 8, limit, is_token_b64url);
        let body = &bytes[i + 8..end];
        if body.len() >= 20 && !is_repeated_char(body) {
            return Some((
                Span {
                    start: i,
                    end,
                    rule: "openai_key",
                },
                end,
            ));
        }
        return None;
    }
    if s.starts_with(b"sk-svcacct-") {
        let end = scan_while(bytes, i + 11, limit, is_token_b64url);
        let body = &bytes[i + 11..end];
        if body.len() >= 20 && !is_repeated_char(body) {
            return Some((
                Span {
                    start: i,
                    end,
                    rule: "openai_key",
                },
                end,
            ));
        }
        return None;
    }
    if s.starts_with(b"sk-") {
        let end = scan_while(bytes, i + 3, limit, is_token_alnum);
        let body = &bytes[i + 3..end];
        if body.len() >= 20
            && !is_repeated_char(body)
            && (end >= limit || !is_token_b64url(bytes[end]))
        {
            return Some((
                Span {
                    start: i,
                    end,
                    rule: "openai_key",
                },
                end,
            ));
        }
    }
    None
}

// Rule 8: Google API key (AIza + 35 [A-Za-z0-9_-])
fn match_google_api_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) || i + 39 > limit || !bytes[i..limit].starts_with(b"AIza") {
        return None;
    }
    if !bytes[i + 4..i + 39].iter().all(|&b| is_token_b64url(b)) {
        return None;
    }
    let end = i + 39;
    if end < limit && is_token_b64url(bytes[end]) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "google_api_key",
        },
        end,
    ))
}

// Rule 9: HuggingFace tokens (hf_ + >=20 alnum)
fn match_huggingface_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) || !bytes[i..limit].starts_with(b"hf_") {
        return None;
    }
    let end = scan_while(bytes, i + 3, limit, is_token_alnum);
    let body = &bytes[i + 3..end];
    if body.len() < 20 || is_repeated_char(body) || !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "huggingface_token",
        },
        end,
    ))
}

// Rule 10: npm tokens (npm_ + >=20 alnum)
fn match_npm_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) || !bytes[i..limit].starts_with(b"npm_") {
        return None;
    }
    let end = scan_while(bytes, i + 4, limit, is_token_alnum);
    let body = &bytes[i + 4..end];
    if body.len() < 20 || is_repeated_char(body) || !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "npm_token",
        },
        end,
    ))
}

// Rule 11: PyPI tokens (pypi- + >=24 [A-Za-z0-9_-])
fn match_pypi_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dash(bytes, i) || !bytes[i..limit].starts_with(b"pypi-") {
        return None;
    }
    let end = scan_while(bytes, i + 5, limit, is_token_b64url);
    let body = &bytes[i + 5..end];
    if body.len() < 24 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "pypi_token",
        },
        end,
    ))
}

// Rule 12: Twilio keys (SK + 32 hex w/ twilio context, or AC + 32 hex w/ twilio/auth context)
fn match_twilio_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) || i + 34 > limit {
        return None;
    }
    let pfx = &bytes[i..i + 2];
    let is_sk = pfx == b"SK";
    let is_ac = pfx == b"AC";
    if !is_sk && !is_ac {
        return None;
    }
    if !bytes[i + 2..i + 34].iter().all(|&b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut end = i + 34;
    if !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }

    // Check for Twilio Basic Auth pair `AC<32hex>:<32hex>`
    if is_ac
        && end + 33 <= limit
        && bytes[end] == b':'
        && bytes[end + 1..end + 33]
            .iter()
            .all(|&b| b.is_ascii_hexdigit())
        && is_right_ident_boundary(bytes, end + 33, limit)
    {
        end += 33;
        return Some((
            Span {
                start: i,
                end,
                rule: "twilio_key",
            },
            end,
        ));
    }

    let win_start = i.saturating_sub(120);
    let win_end = limit.min(end + 60);
    let window = &bytes[win_start..win_end];
    tick(window.len());
    let has_twilio = contains_ascii_case_insensitive(window, b"twilio");
    let has_auth = is_ac && contains_ascii_case_insensitive(window, b"auth");
    if has_twilio || has_auth {
        return Some((
            Span {
                start: i,
                end,
                rule: "twilio_key",
            },
            end,
        ));
    }
    None
}

// Rule 13: SendGrid (SG.<22+>.<40+>)
fn match_sendgrid_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dot(bytes, i) || !bytes[i..limit].starts_with(b"SG.") {
        return None;
    }
    let seg1_end = scan_while(bytes, i + 3, limit, is_token_b64url);
    if seg1_end - (i + 3) < 22 || seg1_end >= limit || bytes[seg1_end] != b'.' {
        return None;
    }
    let seg2_start = seg1_end + 1;
    let seg2_end = scan_while(bytes, seg2_start, limit, is_token_b64url);
    if seg2_end - seg2_start < 40 {
        return None;
    }
    Some((
        Span {
            start: i,
            end: seg2_end,
            rule: "sendgrid_key",
        },
        seg2_end,
    ))
}

// Rule 14: JWT (eyJ[A-Za-z0-9_-]{8,}.eyJ[A-Za-z0-9_-]{8,}.[A-Za-z0-9_-]{8,})
fn match_jwt(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dash(bytes, i) || !bytes[i..limit].starts_with(b"eyJ") {
        return None;
    }
    let seg1_limit = limit.min(i + 4096);
    let seg1_end = scan_while(bytes, i + 3, seg1_limit, is_token_b64url);
    if seg1_end - (i + 3) < 8 || seg1_end >= limit || bytes[seg1_end] != b'.' {
        return None;
    }
    let seg2_start = seg1_end + 1;
    if !bytes[seg2_start..limit].starts_with(b"eyJ") {
        return None;
    }
    let seg2_limit = limit.min(seg2_start + 8192);
    let seg2_end = scan_while(bytes, seg2_start + 3, seg2_limit, is_token_b64url);
    if seg2_end - (seg2_start + 3) < 8 || seg2_end >= limit || bytes[seg2_end] != b'.' {
        return None;
    }
    let seg3_start = seg2_end + 1;
    let seg3_limit = limit.min(seg3_start + 4096);
    let seg3_end = scan_while(bytes, seg3_start, seg3_limit, is_token_b64url);
    if seg3_end - seg3_start < 8 {
        return None;
    }
    Some((
        Span {
            start: i,
            end: seg3_end,
            rule: "jwt",
        },
        seg3_end,
    ))
}

// Rule 15: URL/DB embedded credentials (scheme://user:pass@host)
fn match_url_scheme_len(s: &[u8]) -> usize {
    if s.len() < 7 {
        return 0;
    }
    match s[0].to_ascii_lowercase() {
        b'h' => {
            if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"https://") {
                8
            } else if s[..7].eq_ignore_ascii_case(b"http://") {
                7
            } else {
                0
            }
        }
        b'p' => {
            if s.len() >= 13 && s[..13].eq_ignore_ascii_case(b"postgresql://") {
                13
            } else if s.len() >= 11 && s[..11].eq_ignore_ascii_case(b"postgres://") {
                11
            } else {
                0
            }
        }
        b'm' => {
            if s.len() >= 14 && s[..14].eq_ignore_ascii_case(b"mongodb+srv://") {
                14
            } else if s.len() >= 10 && s[..10].eq_ignore_ascii_case(b"mongodb://") {
                10
            } else if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"mysql://") {
                8
            } else {
                0
            }
        }
        b'r' => {
            if s.len() >= 9 && s[..9].eq_ignore_ascii_case(b"rediss://") {
                9
            } else if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"redis://") {
                8
            } else {
                0
            }
        }
        b'a' => {
            if s.len() >= 8 && s[..8].eq_ignore_ascii_case(b"amqps://") {
                8
            } else if s[..7].eq_ignore_ascii_case(b"amqp://") {
                7
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn match_url_credentials(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if follows_word_byte(bytes, i, |b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let scheme_len = match_url_scheme_len(&bytes[i..limit]);
    if scheme_len == 0 {
        return None;
    }

    let auth_start = i + scheme_len;
    let mut k = auth_start;
    let mut last_at: Option<usize> = None;

    // Scan authority only (never crosses `/`, `?`, `#`, whitespace, quotes, or brackets).
    while k < limit {
        let b = bytes[k];
        if b == b'/'
            || b == b'?'
            || b == b'#'
            || b.is_ascii_whitespace()
            || b == b'"'
            || b == b'\''
            || b == b'`'
            || b == b'<'
            || b == b'>'
            || b == b')'
            || b == b'('
            || b == b'}'
            || b == b'{'
            || b == b','
            || b == b';'
        {
            break;
        }
        if b == b'@' {
            last_at = Some(k);
        }
        k += 1;
    }
    let auth_end = k;
    tick(auth_end - auth_start);
    let at_pos = last_at?;

    // Require non-empty host after `@`.
    if at_pos + 1 >= auth_end {
        return None;
    }
    let host = &bytes[at_pos + 1..auth_end];
    if !host.iter().any(|&b| b.is_ascii_alphanumeric() || b == b'[') {
        return None;
    }

    // Require `user:pass` before `@` (first `:` separates user and pass).
    let userinfo = &bytes[auth_start..at_pos];
    let colon_rel = userinfo.iter().position(|&b| b == b':')?;
    let user = &userinfo[..colon_rel];
    let pass = &userinfo[colon_rel + 1..];
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    // Skip obvious template / already-redacted credential placeholders (strict allowlist for #1794).
    let pass_is_exact_redacted = std::str::from_utf8(pass)
        .ok()
        .is_some_and(is_exact_redacted_sentinel);
    if pass.starts_with(b"$")
        || pass.starts_with(b"<")
        || pass_is_exact_redacted
        || userinfo == b"[REDACTED:url_credentials]"
        || is_repeated_char(pass) && pass[0] == b'*'
    {
        return None;
    }

    Some((
        Span {
            start: auth_start,
            end: at_pos,
            rule: "url_credentials",
        },
        auth_end,
    ))
}

// Rule 16a: Discord webhook URL
const DISCORD_WEBHOOK_PREFIXES: &[&[u8]] = &[
    b"https://discord.com/api/webhooks/",
    b"https://discordapp.com/api/webhooks/",
    b"https://ptb.discord.com/api/webhooks/",
    b"https://canary.discord.com/api/webhooks/",
];

fn match_discord_webhook(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if follows_word_byte(bytes, i, |b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let s = &bytes[i..limit];
    let mut pfx_len = 0usize;
    for &pfx in DISCORD_WEBHOOK_PREFIXES {
        if s.len() >= pfx.len() && s[..pfx.len()].eq_ignore_ascii_case(pfx) {
            pfx_len = pfx.len();
            break;
        }
    }
    if pfx_len == 0 {
        return None;
    }
    let id_start = i + pfx_len;
    let id_end = scan_while(bytes, id_start, limit, |b| b.is_ascii_digit());
    if id_end - id_start < 10 || id_end >= limit || bytes[id_end] != b'/' {
        return None;
    }
    let tok_start = id_end + 1;
    let tok_end = scan_while(bytes, tok_start, limit, is_token_b64url);
    if tok_end - tok_start < 20 {
        return None;
    }
    Some((
        Span {
            start: i,
            end: tok_end,
            rule: "discord_webhook",
        },
        tok_end,
    ))
}

// Rule 16b: Discord bot token ([MNO]<23..27>.<6>.<27..38> with base64 snowflake in seg1)
fn match_discord_bot_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dot(bytes, i) {
        return None;
    }
    let seg1_max = limit.min(i + 30);
    let seg1_end = scan_while(bytes, i, seg1_max, is_token_b64url);
    let seg1_len = seg1_end - i;
    if !(24..=28).contains(&seg1_len) || seg1_end >= limit || bytes[seg1_end] != b'.' {
        return None;
    }
    let seg2_start = seg1_end + 1;
    let seg2_max = limit.min(seg2_start + 8);
    let seg2_end = scan_while(bytes, seg2_start, seg2_max, is_token_b64url);
    if seg2_end - seg2_start != 6 || seg2_end >= limit || bytes[seg2_end] != b'.' {
        return None;
    }
    let seg3_start = seg2_end + 1;
    let seg3_max = limit.min(seg3_start + 42);
    let seg3_end = scan_while(bytes, seg3_start, seg3_max, is_token_b64url);
    let seg3_len = seg3_end - seg3_start;
    if !(27..=38).contains(&seg3_len) {
        return None;
    }
    if seg3_end < limit && is_token_b64url(bytes[seg3_end]) {
        return None;
    }
    if !is_base64_discord_snowflake(&bytes[i..seg1_end]) {
        return None;
    }
    Some((
        Span {
            start: i,
            end: seg3_end,
            rule: "discord_bot_token",
        },
        seg3_end,
    ))
}

fn is_base64_discord_snowflake(seg: &[u8]) -> bool {
    let mut out = Vec::with_capacity(24);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in seg {
        let val: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return false,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    (17..=20).contains(&out.len()) && out.iter().all(|&b| b.is_ascii_digit())
}

// Rule 17: Slack webhook URL (https://hooks.slack.com/services/T.../B.../...)
const SLACK_WEBHOOK_PREFIXES: &[&[u8]] = &[
    b"https://hooks.slack.com/services/",
    b"https://hooks.slack-gov.com/services/",
];

fn match_slack_webhook(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if follows_word_byte(bytes, i, |b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let s = &bytes[i..limit];
    let mut pfx_len = 0usize;
    for &pfx in SLACK_WEBHOOK_PREFIXES {
        if s.len() >= pfx.len() && s[..pfx.len()].eq_ignore_ascii_case(pfx) {
            pfx_len = pfx.len();
            break;
        }
    }
    if pfx_len == 0 {
        return None;
    }
    let t_start = i + pfx_len;
    if t_start >= limit || bytes[t_start] != b'T' {
        return None;
    }
    let t_end = scan_while(bytes, t_start + 1, limit, is_token_alnum);
    if t_end - (t_start + 1) < 6 || t_end >= limit || bytes[t_end] != b'/' {
        return None;
    }
    let b_start = t_end + 1;
    if b_start >= limit || bytes[b_start] != b'B' {
        return None;
    }
    let b_end = scan_while(bytes, b_start + 1, limit, is_token_alnum);
    if b_end - (b_start + 1) < 6 || b_end >= limit || bytes[b_end] != b'/' {
        return None;
    }
    let tok_start = b_end + 1;
    let tok_end = scan_while(bytes, tok_start, limit, is_token_alnum);
    if tok_end - tok_start < 16 {
        return None;
    }
    Some((
        Span {
            start: i,
            end: tok_end,
            rule: "slack_webhook",
        },
        tok_end,
    ))
}

// Rule 18: Shopify tokens (shpat_, shpca_, shppa_, shpss_)
fn match_shopify_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    if !(s.starts_with(b"shpat_")
        || s.starts_with(b"shpca_")
        || s.starts_with(b"shppa_")
        || s.starts_with(b"shpss_"))
    {
        return None;
    }
    let end = scan_while(bytes, i + 6, limit, is_token_alnum);
    let body = &bytes[i + 6..end];
    if body.len() < 20 || is_repeated_char(body) || !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "shopify_token",
        },
        end,
    ))
}

// Rule 19: Linear API key (lin_api_)
fn match_linear_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) || !bytes[i..limit].starts_with(b"lin_api_") {
        return None;
    }
    let end = scan_while(bytes, i + 8, limit, is_token_alnum);
    let body = &bytes[i + 8..end];
    if body.len() < 20 || is_repeated_char(body) || !is_right_ident_boundary(bytes, end, limit) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "linear_api_key",
        },
        end,
    ))
}

// Rule 20: Supabase secret (sbp_, sb_secret_)
fn match_supabase_secret(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    let pfx_len = if s.starts_with(b"sb_secret_") {
        10
    } else if s.starts_with(b"sbp_") {
        4
    } else {
        return None;
    };
    let end = scan_while(bytes, i + pfx_len, limit, is_token_b64url);
    let body = &bytes[i + pfx_len..end];
    if body.len() < 20 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "supabase_secret",
        },
        end,
    ))
}

// Rule 21: Authorization: Bearer <high-entropy >=20>
fn match_authorization_bearer(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if follows_word_byte(bytes, i, is_ident_byte) {
        return None;
    }
    let hdr = b"authorization";
    if i + hdr.len() >= limit || !bytes[i..i + hdr.len()].eq_ignore_ascii_case(hdr) {
        return None;
    }
    // Optional closing quote of the name in JSON (`"Authorization": "Bearer ..."`), plain
    // or escaped (`\"Authorization\": \"Bearer ...\"`).
    let mut k = skip_optional_quote(bytes, i + hdr.len(), limit);
    while k < limit && (bytes[k] == b' ' || bytes[k] == b'\t') {
        k += 1;
    }
    if k >= limit || bytes[k] != b':' {
        return None;
    }
    k += 1;
    while k < limit && (bytes[k] == b' ' || bytes[k] == b'\t') {
        k += 1;
    }
    k = skip_optional_quote(bytes, k, limit);
    let bearer = b"bearer";
    if k + bearer.len() >= limit || !bytes[k..k + bearer.len()].eq_ignore_ascii_case(bearer) {
        return None;
    }
    k += bearer.len();
    if k >= limit || (bytes[k] != b' ' && bytes[k] != b'\t') {
        return None;
    }
    while k < limit && (bytes[k] == b' ' || bytes[k] == b'\t') {
        k += 1;
    }
    let tok_start = k;
    let tok_end = scan_bearer_token(bytes, tok_start, limit);
    if tok_end <= tok_start {
        return None;
    }

    // Prefer a specific Pass 2 rule if the bearer payload itself is a known token (JWT, ghp_, etc.).
    if let Some((spec_span, spec_next)) = try_match_specific_token_at(bytes, tok_start, tok_end) {
        if spec_span.start == tok_start && spec_span.end == tok_end {
            return Some((spec_span, spec_next));
        }
    }

    let raw_tok = std::str::from_utf8(&bytes[tok_start..tok_end]).ok()?;
    if is_exact_redacted_sentinel(raw_tok) {
        return None;
    }
    let glued = strip_glued_redacted_prefix(raw_tok);
    let glued_cleaned = glued.map(strip_exact_redacted_sentinels);
    let core = glued_cleaned
        .as_deref()
        .unwrap_or(raw_tok)
        .trim_matches(|c: char| !c.is_ascii() || c.is_ascii_whitespace());

    if is_benign_placeholder(core) || is_env_var_ref(core) || is_uuid(core) {
        return None;
    }

    if glued.is_some() {
        return if !core.is_empty() {
            Some((
                Span {
                    start: tok_start,
                    end: tok_end,
                    rule: "bearer_token",
                },
                tok_end,
            ))
        } else {
            None
        };
    }

    if core.len() < 20 {
        return None;
    }
    let ent = fast_shannon_entropy(core).max(fast_shannon_entropy(raw_tok));
    if ent < 3.0 {
        return None;
    }
    Some((
        Span {
            start: tok_start,
            end: tok_end,
            rule: "bearer_token",
        },
        tok_end,
    ))
}

fn scan_bearer_token(bytes: &[u8], start: usize, limit: usize) -> usize {
    let starts_redacted = bytes[start..limit].len() >= 9
        && bytes[start..start + 9].eq_ignore_ascii_case(b"[REDACTED");
    let mut k = start;
    let mut saw_redacted_close = false;
    while k < limit {
        let b = bytes[k];
        // A backslash is never part of a bearer token (RFC 6750 `b64token`); in escaped
        // text it starts the `\n`, `\r` or `\"` that ends the header value.
        if b.is_ascii_whitespace()
            || b == b'"'
            || b == b'\''
            || b == b'`'
            || b == b','
            || b == b';'
            || b == b'>'
            || b == b'<'
            || b == b')'
            || b == b'}'
            || b == b'\\'
        {
            break;
        }
        if b == b'[' {
            // A marker this module wrote is one unit: at the start it is the whole value
            // (or the prefix of a glued one, checked by the caller); later it ends the
            // token, exactly as the span it replaced ended the scan before it was written.
            if let Some(n) = exact_sentinel_len_at(bytes, k, limit) {
                if k == start {
                    k += n;
                    saw_redacted_close = true;
                    continue;
                }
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

// Rule 22: Telegram bot token (\d{8,10}:AA[A-Za-z0-9_-]{33,35})
fn match_telegram_bot_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary(bytes, i) {
        return None;
    }
    if i > 0 && bytes[i - 1] == b':' {
        return None;
    }
    let mut k = i;
    while k < limit && bytes[k].is_ascii_digit() && k - i <= 11 {
        k += 1;
    }
    let digit_len = k - i;
    if !(8..=10).contains(&digit_len) || k + 3 > limit {
        return None;
    }
    if &bytes[k..k + 3] != b":AA" {
        return None;
    }
    let rest_start = k + 3;
    let rest_end = scan_while(bytes, rest_start, limit, is_token_b64url);
    let rest_len = rest_end - rest_start;
    if !(33..=35).contains(&rest_len) {
        return None;
    }
    Some((
        Span {
            start: i,
            end: rest_end,
            rule: "telegram_bot_token",
        },
        rest_end,
    ))
}

// Rule 23: Azure Storage AccountKey=[A-Za-z0-9+/=]{40,}
fn match_azure_account_key(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if follows_word_byte(bytes, i, is_ident_byte) {
        return None;
    }
    let pfx = b"accountkey=";
    if i + pfx.len() >= limit || !bytes[i..i + pfx.len()].eq_ignore_ascii_case(pfx) {
        return None;
    }
    let val_start = i + pfx.len();
    // Base64 body `[A-Za-z0-9+/]` followed by at most two trailing `=` chars (prevents O(N^2) on `AccountKey=` repeats).
    let mut k = scan_while(bytes, val_start, limit, |b| {
        b.is_ascii_alphanumeric() || b == b'+' || b == b'/'
    });
    let mut pad = 0usize;
    while k < limit && bytes[k] == b'=' && pad < 2 {
        k += 1;
        pad += 1;
    }
    let val_end = k;
    if val_end - val_start < 40 {
        return None;
    }
    if val_end < limit && (bytes[val_end].is_ascii_alphanumeric() || bytes[val_end] == b'=') {
        return None;
    }
    let val = std::str::from_utf8(&bytes[val_start..val_end]).ok()?;
    if is_repeated_char(val.as_bytes()) || is_benign_placeholder(val) {
        return None;
    }
    Some((
        Span {
            start: val_start,
            end: val_end,
            rule: "azure_storage_key",
        },
        val_end,
    ))
}

// Rule 24: HashiCorp Vault (hvs. / hvb. / hvr.)
fn match_vault_token(bytes: &[u8], i: usize, limit: usize) -> Option<(Span, usize)> {
    if !is_left_boundary_no_dot(bytes, i) {
        return None;
    }
    let s = &bytes[i..limit];
    if !(s.starts_with(b"hvs.") || s.starts_with(b"hvb.") || s.starts_with(b"hvr.")) {
        return None;
    }
    let end = scan_while(bytes, i + 4, limit, is_token_b64url);
    let body = &bytes[i + 4..end];
    if body.len() < 20 || is_repeated_char(body) {
        return None;
    }
    Some((
        Span {
            start: i,
            end,
            rule: "hashicorp_vault_token",
        },
        end,
    ))
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

// ============================================================================
// Pass 3: Context-Aware Assignment Scanner + Shannon Entropy + #1794 Guards
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretKind {
    Password,
    Token,
    Secret,
    Key,
}

impl SecretKind {
    fn rule_name(self) -> &'static str {
        match self {
            SecretKind::Password => "context_password",
            SecretKind::Token => "context_token",
            SecretKind::Secret => "context_secret",
            SecretKind::Key => "context_key",
        }
    }

    fn entropy_threshold(self) -> f64 {
        match self {
            SecretKind::Password => 2.5,
            SecretKind::Token | SecretKind::Secret | SecretKind::Key => 3.0,
        }
    }
}

fn scan_context_assignments(input: &str, covered: &[Span]) -> Vec<Span> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut spans = Vec::new();
    let mut cov_idx = 0usize;
    let mut i = 0usize;
    // Per-quote-kind watermark recording the end-of-line offset where no matching closing quote
    // exists, guaranteeing O(N) total scan time on pathological single-line unclosed quotes.
    let mut no_close_until = [0usize; 5];

    while i < len {
        while cov_idx < covered.len() && covered[cov_idx].end <= i {
            cov_idx += 1;
        }
        if cov_idx < covered.len() && i >= covered[cov_idx].start {
            i = covered[cov_idx].end;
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
        let ident = &input[ident_start..ident_end];
        let kind = match classify_sensitive_ident(ident) {
            Some(k) => k,
            None => {
                i = ident_end;
                continue;
            }
        };

        // Advance past optional closing quote around JSON/TOML key name (`"api_key": "..."`).
        let mut k = ident_end;
        if ident_start > 0
            && (bytes[ident_start - 1] == b'"' || bytes[ident_start - 1] == b'\'')
            && k < len
            && bytes[k] == bytes[ident_start - 1]
        {
            k += 1;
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
        let (val_start, val_end, next_pos, is_quoted) =
            if let Some((q_idx, open_len, close_str)) = starts_with_open_quote(input, k) {
                let inner_start = k + open_len;
                if inner_start < no_close_until[q_idx] {
                    i = ident_end;
                    continue;
                }
                match find_closing_quote(input, inner_start, close_str) {
                    Ok((inner_end, after_close)) => (inner_start, inner_end, after_close, true),
                    Err(eol) => {
                        no_close_until[q_idx] = eol;
                        i = ident_end;
                        continue;
                    }
                }
            } else if require_quoted {
                i = ident_end;
                continue;
            } else {
                let end = scan_unquoted_value(bytes, k, len);
                (k, end, end, false)
            };

        if val_start >= val_end {
            i = next_pos.max(ident_end);
            continue;
        }

        // Skip if already covered by Pass 1 or Pass 2 (more specific rule wins).
        if overlaps_any(covered, val_start, val_end) {
            i = next_pos.max(ident_end);
            continue;
        }

        let raw_val = &input[val_start..val_end];
        if !raw_val.eq_ignore_ascii_case(ident)
            && should_redact_context_value(raw_val, kind, is_quoted)
        {
            spans.push(Span {
                start: val_start,
                end: val_end,
                rule: kind.rule_name(),
            });
            i = next_pos.max(ident_end);
        } else {
            i = next_pos.max(ident_end);
        }
    }

    spans
}

fn overlaps_any(covered: &[Span], start: usize, end: usize) -> bool {
    // Binary search for the first covered span with `span.end > start`.
    let idx = covered.partition_point(|s| s.end <= start);
    idx < covered.len() && covered[idx].start < end
}

fn starts_with_open_quote(input: &str, pos: usize) -> Option<(usize, usize, &'static str)> {
    let rest = input.get(pos..)?;
    if rest.starts_with('"') {
        Some((0, 1, "\""))
    } else if rest.starts_with('\'') {
        Some((1, 1, "'"))
    } else if rest.starts_with('`') {
        Some((2, 1, "`"))
    } else if rest.starts_with('\u{201C}') {
        Some((3, '\u{201C}'.len_utf8(), "\u{201D}"))
    } else if rest.starts_with('\u{2018}') {
        Some((4, '\u{2018}'.len_utf8(), "\u{2019}"))
    } else {
        None
    }
}

fn find_closing_quote(input: &str, start: usize, close: &str) -> Result<(usize, usize), usize> {
    let bytes = input.as_bytes();
    let close_bytes = close.as_bytes();
    let mut k = start;
    while k < bytes.len() {
        let b = bytes[k];
        if b == b'\n' || b == b'\r' {
            return Err(k);
        }
        if b == b'\\' && close_bytes.len() == 1 && k + 1 < bytes.len() {
            let next_len = input[k + 1..].chars().next().map_or(0, char::len_utf8);
            k += 1 + next_len;
            continue;
        }
        if bytes[k..].starts_with(close_bytes) {
            return Ok((k, k + close_bytes.len()));
        }
        k += 1;
    }
    Err(bytes.len())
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
            // another `=` or a stop delimiter / end-of-input; stop at mid-token `=` (e.g. `k=v=k2=v2`).
            let next_ok = k + 1 >= limit
                || is_unquoted_stop_byte(bytes[k + 1])
                || bytes[k + 1] == b']'
                || (bytes[k + 1] == b'='
                    && (k + 2 >= limit
                        || is_unquoted_stop_byte(bytes[k + 2])
                        || bytes[k + 2] == b']'));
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
    k
}

/// Zero-allocation classifier for sensitive assignment keys.
/// Splits on `_`, `-`, `.`, and camelCase boundaries using fixed stack buffers
/// so metadata keys like `password_length`, `token_count`, `public_key`,
/// `primary_key`, and `cache_key` do not false-positive.
fn classify_sensitive_ident(ident: &str) -> Option<SecretKind> {
    let bytes = ident.as_bytes();
    if bytes.len() < 3 {
        return None;
    }
    // O(1) fast-reject on final ASCII letter.
    let last_byte = bytes[bytes.len() - 1].to_ascii_lowercase();
    if !matches!(last_byte, b'd' | b's' | b'e' | b't' | b'n' | b'y') {
        return None;
    }

    let mut prev_buf = [0u8; 24];
    let mut prev_len = 0usize;
    let mut has_prev = false;
    let mut cur_buf = [0u8; 24];
    let mut cur_len = 0usize;
    let mut cur_overflow = false;

    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'_' || b == b'-' || b == b'.' {
            if cur_len > 0 || cur_overflow {
                if !cur_overflow {
                    prev_buf[..cur_len].copy_from_slice(&cur_buf[..cur_len]);
                    prev_len = cur_len;
                    has_prev = true;
                } else {
                    has_prev = false;
                    prev_len = 0;
                }
                cur_len = 0;
                cur_overflow = false;
            }
            continue;
        }
        // Split camelCase (`apiKey` -> `api`, `key`; `JWTKey` -> `jwt`, `key`).
        if b.is_ascii_uppercase() && (cur_len > 0 || cur_overflow) {
            let prev_b = bytes[idx - 1];
            let next_is_lower = idx + 1 < bytes.len() && bytes[idx + 1].is_ascii_lowercase();
            if prev_b.is_ascii_lowercase() || (prev_b.is_ascii_uppercase() && next_is_lower) {
                if !cur_overflow {
                    prev_buf[..cur_len].copy_from_slice(&cur_buf[..cur_len]);
                    prev_len = cur_len;
                    has_prev = true;
                } else {
                    has_prev = false;
                    prev_len = 0;
                }
                cur_len = 0;
                cur_overflow = false;
            }
        }
        if cur_len < cur_buf.len() {
            cur_buf[cur_len] = b.to_ascii_lowercase();
            cur_len += 1;
        } else {
            cur_overflow = true;
        }
    }

    if cur_overflow || cur_len == 0 {
        return None;
    }
    let last = std::str::from_utf8(&cur_buf[..cur_len]).ok()?;
    let prev = if has_prev {
        std::str::from_utf8(&prev_buf[..prev_len]).ok()
    } else {
        None
    };

    match last {
        "password" | "passwd" | "pwd" | "passphrase" | "dbpass" | "userpass" | "adminpass" => {
            Some(SecretKind::Password)
        }
        "pass" => {
            if matches!(
                prev,
                Some(
                    "db" | "database"
                        | "dbms"
                        | "sql"
                        | "mysql"
                        | "pg"
                        | "postgres"
                        | "redis"
                        | "mongo"
                        | "smtp"
                        | "mail"
                        | "ftp"
                        | "ssh"
                        | "admin"
                        | "root"
                        | "user"
                        | "auth"
                        | "login"
                        | "proxy"
                        | "ldap"
                        | "vpn"
                        | "wifi"
                        | "keystore"
                        | "truststore"
                )
            ) {
                Some(SecretKind::Password)
            } else {
                None
            }
        }
        "secret" | "clientsecret" | "jwtsecret" | "appsecret" => {
            if matches!(
                prev,
                Some("has" | "is" | "use" | "enable" | "allow" | "require")
            ) {
                None
            } else {
                Some(SecretKind::Secret)
            }
        }
        "token" | "authtoken" | "accesstoken" | "refreshtoken" | "sessiontoken" | "apitoken" => {
            if matches!(
                prev,
                Some(
                    "page"
                        | "next"
                        | "prev"
                        | "pagination"
                        | "continuation"
                        | "cancel"
                        | "cancellation"
                        | "sync"
                        | "cursor"
                        | "lex"
                        | "lexer"
                        | "parse"
                        | "parser"
                        | "ast"
                        | "syntax"
                        | "has"
                        | "is"
                        | "max"
                        | "min"
                )
            ) {
                None
            } else {
                Some(SecretKind::Token)
            }
        }
        "apikey" | "accesskey" | "privatekey" | "signingkey" | "secretkey" | "encryptionkey"
        | "masterkey" => Some(SecretKind::Key),
        "key" => {
            if matches!(
                prev,
                Some(
                    "public"
                        | "pub"
                        | "primary"
                        | "foreign"
                        | "sort"
                        | "partition"
                        | "shard"
                        | "cache"
                        | "map"
                        | "hash"
                        | "hot"
                        | "shortcut"
                        | "translation"
                        | "i18n"
                        | "locale"
                        | "label"
                        | "display"
                        | "column"
                        | "field"
                        | "index"
                        | "idempotency"
                        | "dedup"
                        | "grouping"
                        | "lookup"
                        | "routing"
                        | "metric"
                        | "object"
                        | "keyboard"
                        | "key"
                        | "press"
                )
            ) {
                None
            } else {
                Some(SecretKind::Key)
            }
        }
        _ => None,
    }
}

fn should_redact_context_value(raw_val: &str, kind: SecretKind, is_quoted: bool) -> bool {
    let trimmed_ws = raw_val.trim();
    if trimmed_ws.is_empty() {
        return false;
    }

    // Idempotency: exact `[REDACTED]` or `[REDACTED:<known_rule>]` is already redacted.
    if is_exact_redacted_sentinel(trimmed_ws) {
        return false;
    }

    // #1794 anti-bypass guard 1: strip leading/trailing non-ASCII padding & surrounding quotes
    // so attackers cannot dilute Shannon entropy with emoji/Unicode padding.
    let mut core = trimmed_ws.trim_matches(|c: char| !c.is_ascii() || c.is_ascii_whitespace());
    core = trim_ascii_quote_pair(core);
    if is_exact_redacted_sentinel(core) {
        return false;
    }

    // #1794 anti-bypass guard 2: reject `[REDACTED` prefix gluing attempts!
    // E.g. `[REDACTED]MyS3cr3t!`, `[REDACTED:fake]xK9mP2vQ`, `[REDACTED_MySecret`.
    // Also preserve idempotency when Pass 2 already redacted a glued token (leaving only
    // exact emitted sentinels like `[REDACTED][REDACTED:github_token]`).
    if let Some(remainder) = strip_glued_redacted_prefix(core) {
        let rem_stripped = strip_exact_redacted_sentinels(remainder);
        let rem_core = rem_stripped
            .trim_matches(|c: char| !c.is_ascii() || c.is_ascii_whitespace())
            .trim_start_matches([':', '-', '_']);
        if !rem_core.is_empty() && !is_benign_placeholder(rem_core) && !is_env_var_ref(rem_core) {
            return true;
        }
        return false;
    }

    // Also handle pure non-ASCII secrets when stripping non-ASCII edges leaves nothing.
    let raw_eval = if core.is_empty() { trimmed_ws } else { core };

    // Preserve idempotency when Pass 2 already redacted an embedded token inside a composite
    // assignment value (e.g. `password = "prefix [REDACTED:github_token]"` or
    // `api_key = "svc_[REDACTED:aws_access_key]"`), while still catching real secrets glued
    // alongside an emitted sentinel.
    let had_embedded_sentinel = raw_eval.contains("[REDACTED");
    let sentinel_stripped = if had_embedded_sentinel {
        Some(strip_exact_redacted_sentinels(raw_eval))
    } else {
        None
    };
    let eval_str = match &sentinel_stripped {
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return false;
            }
            trimmed
        }
        None => raw_eval,
    };

    // Benign false-positive guards.
    if is_env_var_ref(eval_str)
        || is_benign_placeholder(eval_str)
        || is_uuid(eval_str)
        || looks_like_public_url(eval_str)
        || looks_like_file_path(eval_str)
    {
        return false;
    }

    if !is_quoted && looks_like_code_expression(eval_str) {
        return false;
    }

    // Guard against multi-word English prose sentences in quoted assignments.
    if eval_str.contains(' ') {
        match kind {
            SecretKind::Token | SecretKind::Secret | SecretKind::Key => return false,
            SecretKind::Password => {
                if looks_like_english_sentence(eval_str) {
                    return false;
                }
            }
        }
    }

    // Minimum length & character-class sanity checks.
    let char_len = eval_str.chars().count();
    let has_digit = eval_str.bytes().any(|b| b.is_ascii_digit());
    let has_upper = eval_str.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = eval_str.bytes().any(|b| b.is_ascii_lowercase());
    let has_symbol = eval_str
        .bytes()
        .any(|b| b.is_ascii_punctuation() && b != b'_' && b != b'-');
    let class_count =
        (has_digit as u8) + (has_upper as u8) + (has_lower as u8) + (has_symbol as u8);

    match kind {
        SecretKind::Password => {
            if char_len < 6 {
                return false;
            }
            if char_len < 8 && class_count < 2 {
                return false;
            }
        }
        SecretKind::Token | SecretKind::Secret | SecretKind::Key => {
            if char_len < 8 {
                return false;
            }
        }
    }

    // Guard against normal Rust/Python/COBOL code identifiers and single dictionary words
    // when there are no digits/mixed-case/special chars.
    if looks_like_code_identifier(eval_str, kind) {
        return false;
    }

    // Shannon entropy threshold (compute max over stripped core and raw value so padding
    // can never reduce entropy below threshold; never include emitted sentinels in entropy).
    let entropy = if had_embedded_sentinel || eval_str.len() == trimmed_ws.len() {
        fast_shannon_entropy(eval_str)
    } else {
        fast_shannon_entropy(eval_str).max(fast_shannon_entropy(trimmed_ws))
    };
    entropy >= kind.entropy_threshold()
}

fn trim_ascii_quote_pair(s: &str) -> &str {
    if s.len() >= 2 {
        let bytes = s.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        if (first == b'"' && last == b'"')
            || (first == b'\'' && last == b'\'')
            || (first == b'`' && last == b'`')
        {
            return &s[1..s.len() - 1];
        }
    }
    s
}

/// Returns `true` ONLY for exact `[REDACTED]` or `[REDACTED:<known_rule>]`.
fn is_exact_redacted_sentinel(s: &str) -> bool {
    if s == "[REDACTED]" {
        return true;
    }
    if let Some(rest) = s.strip_prefix("[REDACTED:") {
        if let Some(rule) = rest.strip_suffix(']') {
            return KNOWN_RULES.contains(&rule);
        }
    }
    false
}

/// If `s` starts with `[REDACTED` (case-insensitive) and is NOT an exact emitted sentinel,
/// returns the glued remainder (everything after `[REDACTED...]` or after `[REDACTED`).
fn strip_glued_redacted_prefix(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.len() < 9 || !bytes[..9].eq_ignore_ascii_case(b"[REDACTED") {
        return None;
    }
    if is_exact_redacted_sentinel(s) {
        return None;
    }
    if let Some(close_idx) = bytes[9..].iter().position(|&b| b == b']') {
        let inner_bytes = &bytes[9..9 + close_idx];
        if inner_bytes.contains(&b'[') {
            return Some(&s[9..]);
        }
        let after = &s[9 + close_idx + 1..];
        if !after.is_empty() {
            return Some(after);
        }
        // `[REDACTED:<arbitrary_non_known_payload>]` — treat inner payload as smuggled secret!
        let inner = &s[9..9 + close_idx];
        return Some(inner);
    }
    Some(&s[9..])
}

/// Remove exact emitted `[REDACTED]` and `[REDACTED:<known_rule>]` sentinels from `s`,
/// leaving any non-sentinel payload intact for security evaluation.
fn strip_exact_redacted_sentinels(s: &str) -> String {
    if !s.contains("[REDACTED") {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        if bytes[i] == b'[' && bytes[i..].starts_with(b"[REDACTED") {
            if let Some(close_rel) = bytes[i + 9..].iter().position(|&b| b == b']') {
                let end = i + 9 + close_rel + 1;
                if is_exact_redacted_sentinel(&s[i..end]) {
                    i = end;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_env_var_ref(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("${") {
        return rest.ends_with('}') && rest.len() >= 2;
    }
    if let Some(rest) = s.strip_prefix('$') {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    if s.len() >= 3 && s.starts_with('%') && s.ends_with('%') {
        let inner = &s[1..s.len() - 1];
        return !inner.is_empty()
            && inner
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    if s.starts_with("{{") && s.ends_with("}}") {
        return true;
    }
    if let Some(rest) = s.strip_prefix("env:") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    }
    false
}

const EXACT_PLACEHOLDERS: &[&str] = &[
    "127.0.0.1",
    "access_key",
    "anonymous",
    "any",
    "api_key",
    "apikey",
    "array",
    "binary",
    "bool",
    "boolean",
    "bytes",
    "change-me",
    "change_me",
    "changeme",
    "client_secret",
    "default",
    "dummy",
    "empty",
    "enter_password",
    "example",
    "f64",
    "fake",
    "false",
    "fixme",
    "guest",
    "hidden",
    "i32",
    "i64",
    "insert_here",
    "int",
    "integer",
    "localhost",
    "masked",
    "mock",
    "n/a",
    "na",
    "never",
    "nil",
    "none",
    "null",
    "nullable",
    "number",
    "object",
    "optional",
    "passwd",
    "password",
    "placeholder",
    "private_key",
    "put_key_here",
    "redacted",
    "replace-me",
    "replace_me",
    "required",
    "sample",
    "secret",
    "str",
    "string",
    "tbd",
    "test",
    "testing",
    "text",
    "todo",
    "token",
    "true",
    "u32",
    "u64",
    "undefined",
    "unknown",
    "unset",
    "usize",
    "uuid",
    "varchar",
    "void",
    "your-api-key-here",
    "your-key-here",
    "your-password-here",
    "your-secret-here",
    "your-token-here",
    "your_api_key_here",
    "your_key_here",
    "your_password_here",
    "your_secret_here",
    "your_token_here",
];

fn is_benign_placeholder(s: &str) -> bool {
    let stripped_raw = s.trim_matches(|c| c == '<' || c == '>' || c == '{' || c == '}');
    if stripped_raw.is_empty() {
        return true;
    }

    // Angle-bracket templates like `<redacted>`, `<your-api-key>`, `<DB_PASSWORD>`.
    if s.starts_with('<')
        && s.ends_with('>')
        && stripped_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b' ' || b == b'.')
    {
        return true;
    }

    // Repeated single character (`xxxxxxxx`, `********`, `00000000`, `........`).
    if is_repeated_char(stripped_raw.as_bytes()) {
        return true;
    }

    let bytes = stripped_raw.as_bytes();
    if bytes.contains(&b'_') || bytes.contains(&b'-') {
        const PLACEHOLDER_PREFIXES: &[&[u8]] = &[
            b"your_",
            b"your-",
            b"example_",
            b"example-",
            b"dummy_",
            b"dummy-",
            b"fake_",
            b"fake-",
            b"test_",
            b"test-",
            b"mock_",
            b"mock-",
            b"sample_",
            b"sample-",
            b"placeholder_",
            b"placeholder-",
            b"changeme_",
            b"changeme-",
            b"replace_",
            b"replace-",
            b"insert_",
            b"insert-",
        ];
        if PLACEHOLDER_PREFIXES
            .iter()
            .any(|p| bytes.len() >= p.len() && bytes[..p.len()].eq_ignore_ascii_case(p))
        {
            return true;
        }

        const PLACEHOLDER_SUFFIXES: &[&[u8]] = &[
            b"_here",
            b"-here",
            b"_placeholder",
            b"-placeholder",
            b"_example",
            b"-example",
        ];
        if PLACEHOLDER_SUFFIXES.iter().any(|p| {
            bytes.len() >= p.len() && bytes[bytes.len() - p.len()..].eq_ignore_ascii_case(p)
        }) {
            return true;
        }
    }

    // All exact placeholders are <= 24 ASCII bytes; use a stack buffer + binary search.
    if bytes.len() > 24 || !stripped_raw.is_ascii() {
        return false;
    }
    let mut lower_buf = [0u8; 24];
    for (idx, &b) in bytes.iter().enumerate() {
        lower_buf[idx] = b.to_ascii_lowercase();
    }
    let stripped = match std::str::from_utf8(&lower_buf[..bytes.len()]) {
        Ok(v) => v,
        Err(_) => return false,
    };

    EXACT_PLACEHOLDERS.binary_search(&stripped).is_ok()
}

/// Standard 8-4-4-4-12 hyphenated UUID.
fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (idx, &ch) in b.iter().enumerate() {
        if idx == 8 || idx == 13 || idx == 18 || idx == 23 {
            if ch != b'-' {
                return false;
            }
        } else if !ch.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn looks_like_public_url(s: &str) -> bool {
    let b = s.as_bytes();
    let is_http = (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"));
    is_http && !s.contains('@')
}

fn looks_like_file_path(s: &str) -> bool {
    if !s.contains('/') {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~'))
    {
        return false;
    }
    let slash_count = s.bytes().filter(|&b| b == b'/').count();
    let bytes = s.as_bytes();
    const EXTENSIONS: &[&[u8]] = &[
        b".pem", b".key", b".crt", b".cer", b".pub", b".json", b".toml", b".yaml", b".yml",
        b".env", b".txt", b".conf", b".cfg", b".p12", b".pfx", b".der", b".jks", b".rs", b".py",
        b".cbl", b".png", b".jpg", b".svg", b".html", b".css", b".js", b".md",
    ];
    let has_ext = EXTENSIONS.iter().any(|ext| {
        bytes.len() >= ext.len() && bytes[bytes.len() - ext.len()..].eq_ignore_ascii_case(ext)
    });
    if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") || s.starts_with("~/") {
        return slash_count >= 2 || has_ext;
    }
    slash_count >= 1 && has_ext
}

fn looks_like_code_expression(s: &str) -> bool {
    // Rust references / lifetimes / generic types (`&str`, `Option<String>`, `Vec<u8>`)
    if s.starts_with('&') || s.contains("::") || (s.contains('<') && s.ends_with('>')) {
        return true;
    }
    // Function call (`get_secret()`, `os.getenv(...)`)
    if s.contains('(') {
        return true;
    }
    // Unquoted struct literal (`paramsKey{`, `Config{`)
    if let Some(stem) = s.strip_suffix('{') {
        if !stem.is_empty()
            && stem.split('.').all(|p| {
                !p.is_empty()
                    && (p.as_bytes()[0].is_ascii_alphabetic() || p.as_bytes()[0] == b'_')
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            return true;
        }
    }
    // Unquoted array / slice indexing (`sys.argv[2`, `n.path[1`, `items[idx`)
    if let Some(bracket_pos) = s.find('[') {
        if bracket_pos > 0 {
            let base = &s[..bracket_pos];
            let index = &s[bracket_pos + 1..];
            let base_is_ident_path = base.split('.').all(|p| {
                !p.is_empty()
                    && (p.as_bytes()[0].is_ascii_alphabetic() || p.as_bytes()[0] == b'_')
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
            let index_is_simple = !index.is_empty()
                && index
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            if base_is_ident_path && index_is_simple {
                return true;
            }
        }
    }
    // Dotted property access (`self.password`, `config.auth.api_key`, `process.env.API_KEY`)
    if s.contains('.') && !s.contains('/') {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() >= 2
            && parts.iter().all(|p| {
                !p.is_empty()
                    && (p.as_bytes()[0].is_ascii_alphabetic() || p.as_bytes()[0] == b'_')
                    && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            })
        {
            let first = parts[0].to_ascii_lowercase();
            let all_no_digits = parts.iter().all(|p| !p.bytes().any(|b| b.is_ascii_digit()));
            if all_no_digits
                || matches!(
                    first.as_str(),
                    "self"
                        | "this"
                        | "config"
                        | "cfg"
                        | "settings"
                        | "env"
                        | "process"
                        | "os"
                        | "req"
                        | "request"
                        | "ctx"
                        | "context"
                        | "args"
                        | "opts"
                        | "options"
                        | "params"
                        | "state"
                        | "app"
                        | "client"
                        | "server"
                )
            {
                return true;
            }
        }
    }
    false
}

fn looks_like_code_identifier(s: &str, kind: SecretKind) -> bool {
    let bytes = s.as_bytes();
    // Pure lowercase snake_case (`user_auth_handler`, `default_key_name`) with no digits.
    if bytes.contains(&b'_') && bytes.iter().all(|&b| b.is_ascii_lowercase() || b == b'_') {
        return true;
    }
    // Pure SCREAMING_SNAKE_CASE constant (`DEFAULT_API_KEY`, `MAX_TOKEN_LEN`) with no digits.
    if bytes.contains(&b'_') && bytes.iter().all(|&b| b.is_ascii_uppercase() || b == b'_') {
        return true;
    }
    // Pure COBOL SCREAMING-KEBAB (`WS-CUSTOMER-KEY`, `FD-RECORD-TOKEN`) with no digits.
    if bytes.contains(&b'-') && bytes.iter().all(|&b| b.is_ascii_uppercase() || b == b'-') {
        return true;
    }
    // Single lowercase ASCII dictionary word under 20 chars (`authentication`, `configuration`).
    if kind != SecretKind::Password
        && bytes.len() < 20
        && bytes.iter().all(|&b| b.is_ascii_lowercase())
    {
        return true;
    }
    false
}

fn looks_like_english_sentence(s: &str) -> bool {
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.len() < 4 {
        return false;
    }
    words.iter().all(|w| {
        !w.is_empty()
            && w.bytes().all(|b| {
                b.is_ascii_lowercase() || matches!(b, b'.' | b',' | b'!' | b'?' | b'\'' | b'-')
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_budget_exceeded_fails_closed() {
        let input = [
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA ",
            "PRIVATE KEY-----",
        ]
        .concat();
        let err = scan_pem_with_budget(&input, 5).expect_err("tiny budget must fail closed");
        assert!(err.to_string().contains("budget"));
    }

    #[test]
    fn sanitize_label_strips_controls_invisibles_and_caps_256() {
        let raw = "  hello\r\n\tworld\x00\x1b\u{200B}\u{FEFF}!  ";
        assert_eq!(sanitize_label(raw), "hello world!");

        let long = "é".repeat(300);
        let capped = sanitize_label(&long);
        assert_eq!(capped.chars().count(), 256);
    }

    #[test]
    fn mode_off_leaves_secrets_untouched() {
        let input = ["aws=AK", "IAIOSFODNN7EXAMPLE"].concat();
        let res = redact(&input, PrivacyMode::Off).unwrap();
        assert_eq!(res.text, input);
        assert!(res.findings.is_empty());
        assert!(!res.rejected);
    }

    #[test]
    fn exact_placeholders_table_is_strictly_sorted() {
        for w in EXACT_PLACEHOLDERS.windows(2) {
            assert!(
                w[0] < w[1],
                "EXACT_PLACEHOLDERS out of order: {:?} >= {:?}",
                w[0],
                w[1]
            );
        }
    }

    #[test]
    fn idempotent_redaction() {
        let input = [
            "password = \"Tr0ub4dor&3!\" token = \"gh",
            "p_1234567890abcdefghij1234567890abcdef\"",
        ]
        .concat();
        let first = redact(&input, PrivacyMode::Redact).unwrap();
        assert_eq!(first.findings.len(), 2);
        let second = redact(&first.text, PrivacyMode::Redact).unwrap();
        assert_eq!(second.text, first.text);
        assert!(second.findings.is_empty());
    }
}
