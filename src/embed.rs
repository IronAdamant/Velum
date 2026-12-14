//! Deterministic SHA-256 stamping and verification for copied `velum_core/` trees.
//!
//! Normalizes CRLF line endings to LF before hashing so stamps match identically
//! across Windows, macOS, and Linux checkouts.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use crate::velum_core::crypto::{hex_encode, sha256_hex, Sha256};
use crate::velum_core::json::JsonValue;

/// Compiled-in snapshot of the released `src/velum_core/*.rs` files.
pub const COMPILED_CORE_FILES: &[(&str, &[u8])] = &[
    ("crypto.rs", include_bytes!("velum_core/crypto.rs")),
    ("deflate.rs", include_bytes!("velum_core/deflate.rs")),
    ("fence.rs", include_bytes!("velum_core/fence.rs")),
    ("http.rs", include_bytes!("velum_core/http.rs")),
    ("json.rs", include_bytes!("velum_core/json.rs")),
    ("mcp.rs", include_bytes!("velum_core/mcp.rs")),
    ("mod.rs", include_bytes!("velum_core/mod.rs")),
    ("os_tools.rs", include_bytes!("velum_core/os_tools.rs")),
    ("privacy.rs", include_bytes!("velum_core/privacy.rs")),
    ("ssrf.rs", include_bytes!("velum_core/ssrf.rs")),
    ("toml.rs", include_bytes!("velum_core/toml.rs")),
    ("unicode.rs", include_bytes!("velum_core/unicode.rs")),
];

/// Deterministic stamp computed over a sorted set of `*.rs` files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreStamp {
    pub combined_sha256: String,
    pub files: Vec<(String, String)>,
}

impl CoreStamp {
    pub fn to_json(&self) -> JsonValue {
        let file_entries: Vec<(String, JsonValue)> = self
            .files
            .iter()
            .map(|(name, hash)| (name.clone(), JsonValue::Str(hash.clone())))
            .collect();
        JsonValue::object(vec![
            ("stamp", JsonValue::Str(self.combined_sha256.clone())),
            ("file_count", JsonValue::Int(self.files.len() as i64)),
            ("files", JsonValue::Object(file_entries)),
        ])
    }
}

/// Comparison report returned by [`check_embedded_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbedCheckReport {
    pub matched: bool,
    pub expected_stamp: String,
    pub actual_stamp: String,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    pub modified: Vec<String>,
}

impl EmbedCheckReport {
    pub fn to_json(&self) -> JsonValue {
        let to_arr = |items: &[String]| -> JsonValue {
            JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
        };
        JsonValue::object(vec![
            ("match", JsonValue::Bool(self.matched)),
            (
                "expected_stamp",
                JsonValue::Str(self.expected_stamp.clone()),
            ),
            ("actual_stamp", JsonValue::Str(self.actual_stamp.clone())),
            ("missing", to_arr(&self.missing)),
            ("extra", to_arr(&self.extra)),
            ("modified", to_arr(&self.modified)),
        ])
    }
}

/// Normalizes CRLF (`\r\n`) sequences to LF (`\n`).
pub fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Computes a deterministic combined SHA-256 stamp over `(filename, bytes)` entries.
pub fn compute_stamp(mut entries: Vec<(String, Vec<u8>)>) -> CoreStamp {
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut files = Vec::with_capacity(entries.len());
    let mut combined = Sha256::new();

    for (name, raw) in entries {
        let normalized = normalize_crlf(&raw);
        let file_hash = sha256_hex(&normalized);
        combined.update(name.as_bytes());
        combined.update(b"\0");
        combined.update(file_hash.as_bytes());
        combined.update(b"\n");
        files.push((name, file_hash));
    }

    let combined_sha256 = hex_encode(&combined.finalize());
    CoreStamp {
        combined_sha256,
        files,
    }
}

/// Returns the compiled-in stamp of this `velum` binary's released `velum_core/`.
pub fn compiled_core_stamp() -> CoreStamp {
    let entries: Vec<(String, Vec<u8>)> = COMPILED_CORE_FILES
        .iter()
        .map(|(name, bytes)| ((*name).to_string(), bytes.to_vec()))
        .collect();
    compute_stamp(entries)
}

/// Computes the stamp over all `*.rs` files directly inside `dir`.
pub fn dir_core_stamp(dir: &Path) -> io::Result<CoreStamp> {
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) if n.ends_with(".rs") => n.to_string(),
            _ => continue,
        };
        let bytes = fs::read(&path)?;
        entries.push((name, bytes));
    }
    Ok(compute_stamp(entries))
}

/// Verifies that `dir` (for example a copied `src/velum/` directory in `Mnema` or
/// `Atlas`) matches the compiled-in released `velum_core` stamp.
pub fn check_embedded_dir(dir: &Path) -> io::Result<EmbedCheckReport> {
    let expected = compiled_core_stamp();
    let actual = dir_core_stamp(dir)?;

    let exp_map: BTreeMap<&str, &str> = expected
        .files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let act_map: BTreeMap<&str, &str> = actual
        .files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    let mut missing = Vec::new();
    let mut modified = Vec::new();
    let mut extra = Vec::new();

    for (&name, &exp_hash) in &exp_map {
        match act_map.get(name) {
            None => missing.push(name.to_string()),
            Some(&act_hash) if act_hash != exp_hash => modified.push(name.to_string()),
            Some(_) => {}
        }
    }
    for &name in act_map.keys() {
        if !exp_map.contains_key(name) {
            extra.push(name.to_string());
        }
    }

    let matched = expected.combined_sha256 == actual.combined_sha256
        && missing.is_empty()
        && extra.is_empty()
        && modified.is_empty();

    Ok(EmbedCheckReport {
        matched,
        expected_stamp: expected.combined_sha256,
        actual_stamp: actual.combined_sha256,
        missing,
        extra,
        modified,
    })
}
