# Embedding Velum's Core

A pure-`std` Rust crate that forbids third-party dependencies can still use Velum's audited security, codec, compression, HTTP, SSRF, MCP, and OS-tool primitives by copying one directory verbatim. This is how `Mnema` and `Atlas` consume Velum.

## 1. Copy `src/velum_core/` Verbatim

Copy the entire `src/velum_core/` directory (all 12 `.rs` files: `mod.rs` plus the 11 modules) from a Velum release tag, unchanged, into `src/velum/` in your crate, and declare it in `src/lib.rs`:

```rust
pub mod velum;
```

Every file inside `src/velum_core/` imports strictly `std` and sibling `super::*` modules -- zero `crate::` paths and zero external crates. Do not edit any file inside your copied `src/velum/` directory, not even comments or formatting: any content edit changes the combined SHA-256 stamp and fails both `tests/velum_copy.rs` and `velum embed-check`. To upgrade, re-copy the entire directory from a newer Velum tag and update your pinned stamp.

### Embedded Files (12 files in `v0.1.0`)

- `mod.rs`
- `crypto.rs`
- `deflate.rs`
- `fence.rs`
- `http.rs`
- `json.rs`
- `mcp.rs`
- `os_tools.rs`
- `privacy.rs`
- `ssrf.rs`
- `toml.rs`
- `unicode.rs`

## 2. How the Core Stamp Is Computed

`velum` computes a deterministic combined SHA-256 stamp over a directory's `*.rs` files (`src/embed.rs`):

1. Collect all regular `*.rs` files directly inside the target directory.
2. Sort filenames ascending by UTF-8 byte order.
3. For each file, normalise every CRLF (`\r\n`) sequence to LF (`\n`) and compute its lowercase hex SHA-256 digest (`file_hash`).
4. Update a combined `Sha256` hasher with `<filename>\0<file_hash>\n` for every file in sorted order.
5. Encode the final 32-byte digest as 64 lowercase hex characters.

Current `v0.1.0` released core stamp (from `conformance/core-stamps.txt`):

```text
4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae
```

## 3. Pin and Test the Copy in Your Crate

Store the released stamp as a constant (for example `VELUM_EXPECTED_STAMP` in `src/types.rs`) and add a `tests/velum_copy.rs` integration test that recomputes the stamp on every `cargo test` run:

```rust
// tests/velum_copy.rs
use std::fs;
use std::path::Path;

use my_crate::types::VELUM_EXPECTED_STAMP;
use my_crate::velum::crypto::{hex_encode, sha256_hex, Sha256};

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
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

#[test]
fn velum_copy_matches_expected_sha256_stamp() {
    let velum_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum");
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in fs::read_dir(&velum_dir).expect("read src/velum") {
        let path = entry.expect("dir entry").path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.ends_with(".rs") {
                    entries.push((name.to_string(), fs::read(&path).expect("read module")));
                }
            }
        }
    }
    assert_eq!(entries.len(), 12);
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut combined = Sha256::new();
    for (name, raw) in entries {
        let file_hash = sha256_hex(&normalize_crlf(&raw));
        combined.update(name.as_bytes());
        combined.update(b"\0");
        combined.update(file_hash.as_bytes());
        combined.update(b"\n");
    }
    assert_eq!(hex_encode(&combined.finalize()), VELUM_EXPECTED_STAMP);
}
```

## 4. Verify Freshness with `velum embed-check`

While `tests/velum_copy.rs` proves your copy matches the stamp pinned in your repo, `velum embed-check` compares your directory against the compiled-in released `velum_core/` snapshot of the `velum` binary:

```sh
$ velum embed-check ../Mnema/src/velum
embed-check: OK (stamp=4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae)

$ velum embed-check ../Atlas/src/velum --json
{"match":true,"expected_stamp":"4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae","actual_stamp":"4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae","missing":[],"extra":[],"modified":[]}
```

| Exit code | Meaning |
| --- | --- |
| `0` | Exact match: every file hash and the combined stamp match the compiled-in Velum core. |
| `1` | Mismatch: lists `missing`, `extra`, and `modified` files along with expected and actual stamps. |
| `2` | Usage or I/O error (for example, directory missing or unreadable). |

You can also print the compiled-in stamp or compute the stamp of any directory without comparing:

```sh
velum core-stamp --json
velum core-stamp src/velum --json
```

## 5. Windows CRLF Handling

Windows checkouts with `core.autocrlf` enabled rewrite `\n` to `\r\n`. Both `velum embed-check` and the `tests/velum_copy.rs` recipe normalise `\r\n` to `\n` prior to hashing, so an unedited copy passes identically on Linux, macOS, and Windows. Keep `.gitattributes` clean (`* text=auto eol=lf` for Rust sources) so diffs stay minimal when syncing across platforms.
