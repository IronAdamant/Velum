# Embedding Velum's Core

A pure-`std` Rust crate that forbids external crates can embed either the entire `src/velum_core/` directory (as Mnema, Atlas, and Praxis do) or only the modules it needs (for example `crypto.rs` + `stamp.rs`, or those plus `fence.rs` + `unicode*.rs`).

Every file inside `src/velum_core/` imports strictly `std` and sibling `super::*` modules -- zero `crate::` paths and zero third-party crates. Do not edit any copied core file (not even comments or formatting); upgrade by re-copying from a newer Velum release and updating your pinned hashes.

## 1. Full Copy vs Subset Copy

### Full copy

Copy every `*.rs` file from `src/velum_core/` (including `mod.rs`) unchanged into `src/velum/` in your crate and declare `pub mod velum;` in `src/lib.rs`.

### Subset copy

Copy only the modules you use -- plus every sibling module they import via `super::` -- into `src/velum/` in your crate, and write a minimal `src/velum/mod.rs` containing ONLY attributes (optional) and `pub mod <name>;` lines for the copied files.

Common subsets:

- **SHA-256 only** (zero core dependencies):
  - Copy: `crypto.rs`
  - `src/velum/mod.rs`: `pub mod crypto;`
- **SHA-256 + canonical stamps (`sha256-c1` / `sha256`)**:
  - Copy: `crypto.rs`, `stamp.rs`
  - `src/velum/mod.rs`: `pub mod crypto; pub mod stamp;`
- **Prompt fencing + invisible-character stripping** (also needs `crypto.rs` and the `unicode*.rs` modules):
  - Copy: `crypto.rs`, `unicode.rs` (plus any `unicode_*.rs` split modules), `fence.rs`
  - `src/velum/mod.rs`: declare each copied module.
- **Git-root & `$HOME` guard only** (zero core dependencies):
  - Copy: `root.rs`
  - `src/velum/mod.rs`: `pub mod root;`
- **Suite v0.3.x shared conventions (`root` + `git_config` + `git_union` + `health` + `compact`)**:
  - Copy: `root.rs`, `git_config.rs`, `git_union.rs`, `health.rs`, `compact.rs`, `json.rs`, `json_parse.rs`
  - `src/velum/mod.rs`: declare all seven copied modules.

`velum embed-check <DIR>` checks both full and subset copies:

1. Normalises CRLF (`\r\n`) to LF (`\n`) and checks every copied file's SHA-256 against the per-file ledger in `conformance/core-stamps.txt`.
2. Scans every present file for sibling `super::<module>` references and fails if any required sibling file is missing from `<DIR>`.
3. For a full copy, verifies `mod.rs` by exact hash. For a strict subset copy, allows a `mod.rs` containing only `//` line comments, allow-listed bare attributes (`allow`, `warn`, `deny`, `forbid`, `expect`, `cfg` with identifier/paren/comma/`::` tokens only -- zero strings, chars, block comments, `=`, `path`, `cfg_attr`, `doc`, or macros), and `pub mod <present>;` declarations.
4. Prints which release the copy matches (`release=<ver> kind=<full|subset>`) and exits `0`, or exits `1` naming every modified, extra, or missing file.

## 2. Stamp Format and Release Ledger

`conformance/core-stamps.txt` is append-only and records each release's combined stamp plus per-file hashes:

```text
<release>  <combined_sha256>
<release>/<filename.rs>  <file_sha256>
```

The combined stamp sorts filenames ascending by UTF-8 byte order, normalises CRLF to LF for each file, hashes each file with lowercase hex SHA-256, feeds `<filename>\0<file_hash>\n` into a single SHA-256 hasher, and encodes the digest as 64 lowercase hex digits.

When cutting a Velum release, generate the ledger block with one command:

```sh
velum core-stamp --ledger --release 0.3.0
```

## 3. Pin and Test the Copy in Your Crate (`tests/velum_copy.rs`)

Add `tests/velum_copy.rs` in your crate so `cargo test` fails immediately if a copied core file drifts.

### Recipe for a subset copy (for example `crypto.rs` + `stamp.rs`)

```rust
// tests/velum_copy.rs
use std::fs;
use std::path::Path;

use my_crate::velum::crypto::sha256_hex;

const EXPECTED_FILES: &[(&str, &str)] = &[
    ("crypto.rs", "<sha256 from conformance/core-stamps.txt>"),
    ("stamp.rs", "<sha256 from conformance/core-stamps.txt>"),
];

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
fn velum_subset_matches_pinned_hashes() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum");
    for &(name, expected) in EXPECTED_FILES {
        let raw = fs::read(dir.join(name)).unwrap_or_else(|e| panic!("read {name}: {e}"));
        let actual = sha256_hex(&normalize_crlf(&raw));
        assert_eq!(actual, expected, "src/velum/{name} drifted from pinned Velum release");
    }
}
```

### Recipe for a full copy

For a full copy of `src/velum_core/`, pin the single combined stamp line (`<release>  <combined_sha256>`) and hash `<filename>\0<file_hash>\n` across all sorted `*.rs` files in `src/velum/` using `Sha256::new()`, `update()`, and `finalize_hex()`.

## 4. CI Check

Run `velum embed-check` in CI against your embedded directory:

```sh
velum embed-check src/velum
```

Or machine-readable JSON:

```sh
velum embed-check src/velum --json
```

| Exit code | Meaning |
| --- | --- |
| `0` | Every present file and sibling dependency matches a recorded Velum release. |
| `1` | Mismatch: lists `modified`, `missing_deps`, `missing`, and `extra` files. |
| `2` | Usage or directory read error. |

## 5. Windows CRLF Handling

Windows checkouts with `core.autocrlf` enabled rewrite `\n` to `\r\n`. Both `velum embed-check` and the `tests/velum_copy.rs` recipe normalise `\r\n` to `\n` before hashing, so an untouched copy verifies identically on Linux, macOS, and Windows. Keep `.gitattributes` set to LF (`* text=auto eol=lf` for Rust sources) to avoid noisy diffs.
