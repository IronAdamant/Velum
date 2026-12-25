//! Deterministic SHA-256 stamping and verification for full and subset
//! `velum_core/` copies against `conformance/core-stamps.txt`.
//!
//! Normalizes CRLF line endings to LF before hashing so stamps match identically
//! across Windows, macOS, and Linux checkouts.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use crate::embed_deps::{extract_super_deps, is_valid_subset_mod_rs};
use crate::velum_core::crypto::{hex_encode, sha256_hex, Sha256};
use crate::velum_core::json::JsonValue;

/// Compiled-in copy of the append-only release ledger (`conformance/core-stamps.txt`).
pub const CORE_LEDGER_TEXT: &str = include_str!("../conformance/core-stamps.txt");

/// Compiled-in snapshot of the released `src/velum_core/*.rs` files.
#[rustfmt::skip]
pub const COMPILED_CORE_FILES: &[(&str, &[u8])] = &[
    ("compact.rs", include_bytes!("velum_core/compact.rs")),
    ("crypto.rs", include_bytes!("velum_core/crypto.rs")),
    ("deflate.rs", include_bytes!("velum_core/deflate.rs")),
    ("deflate_ooxml.rs", include_bytes!("velum_core/deflate_ooxml.rs")),
    ("deflate_pdf.rs", include_bytes!("velum_core/deflate_pdf.rs")),
    ("deflate_zip.rs", include_bytes!("velum_core/deflate_zip.rs")),
    ("fence.rs", include_bytes!("velum_core/fence.rs")),
    ("git_config.rs", include_bytes!("velum_core/git_config.rs")),
    ("git_union.rs", include_bytes!("velum_core/git_union.rs")),
    ("health.rs", include_bytes!("velum_core/health.rs")),
    ("http.rs", include_bytes!("velum_core/http.rs")),
    ("http_parse.rs", include_bytes!("velum_core/http_parse.rs")),
    ("json.rs", include_bytes!("velum_core/json.rs")),
    ("json_parse.rs", include_bytes!("velum_core/json_parse.rs")),
    ("mcp.rs", include_bytes!("velum_core/mcp.rs")),
    ("mcp_dispatch.rs", include_bytes!("velum_core/mcp_dispatch.rs")),
    ("mod.rs", include_bytes!("velum_core/mod.rs")),
    ("os_tools.rs", include_bytes!("velum_core/os_tools.rs")),
    ("os_tools_resolve.rs", include_bytes!("velum_core/os_tools_resolve.rs")),
    ("privacy.rs", include_bytes!("velum_core/privacy.rs")),
    ("privacy_context.rs", include_bytes!("velum_core/privacy_context.rs")),
    ("privacy_context_eval.rs", include_bytes!("velum_core/privacy_context_eval.rs")),
    ("privacy_pem.rs", include_bytes!("velum_core/privacy_pem.rs")),
    ("privacy_placeholders.rs", include_bytes!("velum_core/privacy_placeholders.rs")),
    ("privacy_tokens.rs", include_bytes!("velum_core/privacy_tokens.rs")),
    ("privacy_tokens_helpers.rs", include_bytes!("velum_core/privacy_tokens_helpers.rs")),
    ("privacy_tokens_more.rs", include_bytes!("velum_core/privacy_tokens_more.rs")),
    ("privacy_tokens_prefixes.rs", include_bytes!("velum_core/privacy_tokens_prefixes.rs")),
    ("privacy_tokens_urls.rs", include_bytes!("velum_core/privacy_tokens_urls.rs")),
    ("root.rs", include_bytes!("velum_core/root.rs")),
    ("ssrf.rs", include_bytes!("velum_core/ssrf.rs")),
    ("stamp.rs", include_bytes!("velum_core/stamp.rs")),
    ("toml.rs", include_bytes!("velum_core/toml.rs")),
    ("toml_parse.rs", include_bytes!("velum_core/toml_parse.rs")),
    ("toml_scalar.rs", include_bytes!("velum_core/toml_scalar.rs")),
    ("unicode.rs", include_bytes!("velum_core/unicode.rs")),
    ("unicode_nfkc.rs", include_bytes!("velum_core/unicode_nfkc.rs")),
    ("unicode_tables.rs", include_bytes!("velum_core/unicode_tables.rs")),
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

/// One release entry parsed from `conformance/core-stamps.txt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseStamp {
    pub release: String,
    pub combined_sha256: String,
    pub files: BTreeMap<String, String>,
}

/// Parses `conformance/core-stamps.txt` into ordered release entries.
///
/// Format:
/// - `<release>  <64 hex>` records a release's combined core stamp.
/// - `<release>/<file.rs>  <64 hex>` records one per-file normalized SHA-256.
pub fn parse_ledger(text: &str) -> Result<Vec<ReleaseStamp>, String> {
    let mut order: Vec<String> = Vec::new();
    let mut map: BTreeMap<String, ReleaseStamp> = BTreeMap::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let key = parts
            .next()
            .ok_or_else(|| format!("ledger line {}: missing key", idx + 1))?;
        let hash = parts
            .next()
            .ok_or_else(|| format!("ledger line {}: missing hash", idx + 1))?;
        if parts.next().is_some() {
            return Err(format!(
                "ledger line {}: unexpected trailing token",
                idx + 1
            ));
        }
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(format!(
                "ledger line {}: expected 64 lowercase hex digits, got '{hash}'",
                idx + 1
            ));
        }

        if let Some((release, file)) = key.split_once('/') {
            let entry = map.entry(release.to_string()).or_insert_with(|| {
                order.push(release.to_string());
                ReleaseStamp {
                    release: release.to_string(),
                    combined_sha256: String::new(),
                    files: BTreeMap::new(),
                }
            });
            entry.files.insert(file.to_string(), hash.to_string());
        } else {
            let entry = map.entry(key.to_string()).or_insert_with(|| {
                order.push(key.to_string());
                ReleaseStamp {
                    release: key.to_string(),
                    combined_sha256: String::new(),
                    files: BTreeMap::new(),
                }
            });
            entry.combined_sha256 = hash.to_string();
        }
    }

    let mut out = Vec::with_capacity(order.len());
    for release in order {
        if let Some(entry) = map.remove(&release) {
            if entry.combined_sha256.is_empty() {
                return Err(format!(
                    "ledger release '{release}' is missing its combined stamp line"
                ));
            }
            out.push(entry);
        }
    }
    Ok(out)
}

/// Formats one release's combined stamp and sorted per-file hashes for
/// `conformance/core-stamps.txt`.
pub fn format_ledger_block(release: &str, stamp: &CoreStamp) -> String {
    let mut out = String::new();
    out.push_str(&format!("{release}  {}\n", stamp.combined_sha256));
    for (name, hash) in &stamp.files {
        out.push_str(&format!("{release}/{name}  {hash}\n"));
    }
    out
}

/// Comparison report returned by [`check_embedded_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbedCheckReport {
    pub matched: bool,
    pub release: Option<String>,
    pub copy_kind: Option<String>,
    pub expected_stamp: String,
    pub actual_stamp: String,
    pub checked_files: Vec<String>,
    pub missing: Vec<String>,
    pub missing_deps: Vec<String>,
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
                "release",
                match &self.release {
                    Some(r) => JsonValue::Str(r.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "copy_kind",
                match &self.copy_kind {
                    Some(k) => JsonValue::Str(k.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "expected_stamp",
                JsonValue::Str(self.expected_stamp.clone()),
            ),
            ("actual_stamp", JsonValue::Str(self.actual_stamp.clone())),
            ("checked_files", to_arr(&self.checked_files)),
            ("missing", to_arr(&self.missing)),
            ("missing_deps", to_arr(&self.missing_deps)),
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

/// Reads all `*.rs` files directly inside `dir`.
fn read_dir_rs_files(dir: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut entries = BTreeMap::new();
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
        entries.insert(name, bytes);
    }
    Ok(entries)
}

/// Computes the stamp over all `*.rs` files directly inside `dir`.
pub fn dir_core_stamp(dir: &Path) -> io::Result<CoreStamp> {
    let raw = read_dir_rs_files(dir)?;
    let entries: Vec<(String, Vec<u8>)> = raw.into_iter().collect();
    Ok(compute_stamp(entries))
}

fn known_releases() -> Vec<ReleaseStamp> {
    let mut releases = parse_ledger(CORE_LEDGER_TEXT).unwrap_or_default();
    let compiled = compiled_core_stamp();
    if !releases
        .iter()
        .any(|r| r.combined_sha256 == compiled.combined_sha256)
    {
        releases.push(ReleaseStamp {
            release: env!("CARGO_PKG_VERSION").to_string(),
            combined_sha256: compiled.combined_sha256,
            files: compiled.files.into_iter().collect(),
        });
    }
    // Newest release first so identical files prefer the latest release label.
    releases.reverse();
    releases
}

fn check_super_deps(
    raw_files: &BTreeMap<String, Vec<u8>>,
    present: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut missing_set: BTreeSet<String> = BTreeSet::new();
    let mut missing_deps = Vec::new();
    for (name, bytes) in raw_files {
        if name == "mod.rs" {
            continue;
        }
        if let Ok(src) = std::str::from_utf8(bytes) {
            for dep in extract_super_deps(src) {
                if !present.contains(&dep) {
                    missing_set.insert(dep.clone());
                    missing_deps.push(format!("{dep} (required by {name})"));
                }
            }
        }
    }
    (missing_set.into_iter().collect(), missing_deps)
}

/// Verifies that `dir` (a full or subset `src/velum/` copy) matches a known
/// Velum release in `conformance/core-stamps.txt` and includes every sibling
/// `super::<module>` dependency required by its present files.
pub fn check_embedded_dir(dir: &Path) -> io::Result<EmbedCheckReport> {
    let raw_files = read_dir_rs_files(dir)?;
    let actual = compute_stamp(
        raw_files
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    );
    let checked_files: Vec<String> = raw_files.keys().cloned().collect();
    let present: BTreeSet<String> = raw_files.keys().cloned().collect();
    let act_map: BTreeMap<&str, &str> = actual
        .files
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let releases = known_releases();
    let default_expected = releases
        .first()
        .map(|r| r.combined_sha256.clone())
        .unwrap_or_default();

    let non_mod_count = present.iter().filter(|n| n.as_str() != "mod.rs").count();
    if non_mod_count == 0 {
        return Ok(EmbedCheckReport {
            matched: false,
            release: None,
            copy_kind: None,
            expected_stamp: default_expected,
            actual_stamp: actual.combined_sha256,
            checked_files,
            missing: vec!["no core module files found".to_string()],
            missing_deps: Vec::new(),
            extra: Vec::new(),
            modified: Vec::new(),
        });
    }

    let (missing_dep_files, missing_deps) = check_super_deps(&raw_files, &present);

    // 1. Exact full-copy match by combined stamp (also covers releases with combined stamp only).
    for rel in &releases {
        if rel.combined_sha256 == actual.combined_sha256 && missing_deps.is_empty() {
            return Ok(EmbedCheckReport {
                matched: true,
                release: Some(rel.release.clone()),
                copy_kind: Some("full".to_string()),
                expected_stamp: rel.combined_sha256.clone(),
                actual_stamp: actual.combined_sha256,
                checked_files,
                missing: Vec::new(),
                missing_deps: Vec::new(),
                extra: Vec::new(),
                modified: Vec::new(),
            });
        }
    }

    // 2. Subset or per-file match against any release with per-file hashes.
    for rel in &releases {
        if rel.files.is_empty() {
            continue;
        }
        let rel_non_mod_count = rel.files.keys().filter(|n| n.as_str() != "mod.rs").count();
        let is_strict_subset = non_mod_count < rel_non_mod_count;
        let mut all_ok = missing_deps.is_empty();

        for (&name, &act_hash) in &act_map {
            if name == "mod.rs" && is_strict_subset {
                let exact = rel.files.get("mod.rs").map(String::as_str) == Some(act_hash);
                let valid_subset_mod = raw_files
                    .get("mod.rs")
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(|s| is_valid_subset_mod_rs(s, &present))
                    .unwrap_or(false);
                if !exact && !valid_subset_mod {
                    all_ok = false;
                    break;
                }
                continue;
            }
            match rel.files.get(name) {
                Some(exp_hash) if exp_hash == act_hash => {}
                _ => {
                    all_ok = false;
                    break;
                }
            }
        }

        if all_ok {
            let kind = if is_strict_subset || !present.contains("mod.rs") {
                "subset"
            } else {
                "full"
            };
            return Ok(EmbedCheckReport {
                matched: true,
                release: Some(rel.release.clone()),
                copy_kind: Some(kind.to_string()),
                expected_stamp: rel.combined_sha256.clone(),
                actual_stamp: actual.combined_sha256,
                checked_files,
                missing: Vec::new(),
                missing_deps: Vec::new(),
                extra: Vec::new(),
                modified: Vec::new(),
            });
        }
    }

    // 3. No release matched: diagnose against the best-matching release with per-file hashes.
    let best = releases
        .iter()
        .filter(|r| !r.files.is_empty())
        .max_by_key(|r| {
            act_map
                .iter()
                .filter(|&(&name, &h)| r.files.get(name).map(String::as_str) == Some(h))
                .count()
        });

    let mut modified = Vec::new();
    let mut extra = Vec::new();
    let mut expected_stamp = default_expected;

    if let Some(rel) = best {
        expected_stamp = rel.combined_sha256.clone();
        let rel_non_mod_count = rel.files.keys().filter(|n| n.as_str() != "mod.rs").count();
        let is_strict_subset = non_mod_count < rel_non_mod_count;

        for (&name, &act_hash) in &act_map {
            if name == "mod.rs" && is_strict_subset {
                let exact = rel.files.get("mod.rs").map(String::as_str) == Some(act_hash);
                let valid_subset_mod = raw_files
                    .get("mod.rs")
                    .and_then(|b| std::str::from_utf8(b).ok())
                    .map(|s| is_valid_subset_mod_rs(s, &present))
                    .unwrap_or(false);
                if !exact && !valid_subset_mod {
                    modified.push(name.to_string());
                }
                continue;
            }
            match rel.files.get(name) {
                None => extra.push(name.to_string()),
                Some(exp_hash) if exp_hash != act_hash => modified.push(name.to_string()),
                Some(_) => {}
            }
        }
    }

    Ok(EmbedCheckReport {
        matched: false,
        release: None,
        copy_kind: None,
        expected_stamp,
        actual_stamp: actual.combined_sha256,
        checked_files,
        missing: missing_dep_files,
        missing_deps,
        extra,
        modified,
    })
}
