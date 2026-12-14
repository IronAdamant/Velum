# Velum Specification

Version 1 (`v0.1.0`, 2026-12-14). Normative contract for `velum` and its embeddable pure-`std` core (`src/velum_core/`).

## 1. Design Principle & Crate Invariants

Velum provides security, codec, compression, networking, and MCP protocol primitives for standalone zero-dependency Rust tools (`Mnema`, `Atlas`, and sibling Mem-Harness crates).

1. **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are empty; no `[target.*]` dependency tables; `Cargo.lock` contains strictly 1 package (`velum`).
2. **No unsafe code:** `#![forbid(unsafe_code)]` on every crate root.
3. **Self-contained core:** Every file under `src/velum_core/` imports strictly `std` and sibling `super::*` modules (zero `crate::` references).
4. **Fail-closed default:** Ambiguous syntax, oversized payloads, hostile headers, blocked IP ranges, zip bombs, and unknown flags return structured errors rather than silently degrading.

## 2. Core Stamp Format (`embed.rs`)

A Velum core directory stamp deterministically fingerprints all `*.rs` files directly inside `src/velum_core/` (12 files in `v0.1.0`):

1. Enumerate all regular `*.rs` files directly inside the directory.
2. Sort filenames ascending by UTF-8 byte order (`Ord` on `String`).
3. For each file, normalise every CRLF (`0x0D 0x0A`) sequence to LF (`0x0A`) and compute lowercase hex SHA-256 (`file_hash`).
4. Feed `<filename>\0<file_hash>\n` for each file in sorted order into a single SHA-256 hasher.
5. Encode the final 32-byte digest as 64 lowercase hex digits (`combined_sha256`).

Current `v0.1.0` core stamp (recorded in `conformance/core-stamps.txt`):

```text
4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae
```

## 3. Codecs & Unicode (`json.rs`, `toml.rs`, `unicode.rs`, `crypto.rs`)

- **Crypto (`crypto.rs`):** FIPS 180-4 SHA-256 and SHA-1, Castagnoli CRC32C (`0x82F63B78`), constant-time byte slice equality (`ct_eq`), OS-backed randomness (`random_bytes`, `random_hex`), and RFC 9562 UUIDv7.
- **JSON (`json.rs`):** Strict RFC 8259 grammar, order-preserving objects, `MAX_NESTING_DEPTH = 128`, UTF-16 surrogate pair decoding, `NaN`/`Infinity` forbidden, trailing non-whitespace bytes forbidden.
- **TOML (`toml.rs`):** TOML 1.0 tables, arrays of tables, dotted keys, inline tables, multiline strings, `MAX_NESTING_DEPTH = 128`. `strip_untrusted_project_keys` recursively strips all 16 security-sensitive keys (`write`, `import`, `recall_boost`, `write_policy`, `admin_policy`, `server`, `auth`, `privacy`, `hooks`, `upgrade`, `models`, `embedder_url`, `llm_api_key`, `database_url`, `allow_mcp_dream_apply`, `allow_mcp_bulk_delete`) before merging project-local config.
- **Unicode (`unicode.rs`):**
  - `is_invisible`: exact 23-range predicate covering C0 controls (excluding `\t`, `\n`, `\r`), DEL+C1 (`0x7F..=0x9F`), soft hyphen, bidi controls, zero-width spaces/joiners, Mongolian/Hangul fillers, variation selectors, BOM, interlinear annotations, musical format chars, and Unicode Tags (`U+E0000..=U+E007F`, `U+E0100..=U+E01EF`).
  - `tombstone_hash(s)`: `strip_invisible` -> `nfkc_normalize` -> `casefold_fixpoint` (up to 6 iterations) -> collapse/trim whitespace -> lowercase SHA-256 hex.

## 4. Privacy Redaction DFA (`privacy.rs`)

- **Modes:** `Redact` (replace matches with `[REDACTED:<rule>]`), `Strict` (same replacement plus `rejected = true` if any finding occurs), `Off` (no-op).
- **3-Pass O(N) Pipeline:**
  1. Invisible-stripped projection (`CleanView`) mapping clean offsets back to exact original UTF-8 byte offsets.
  2. Pass 1: DoS-bounded linear PEM private key block scanner.
  3. Pass 2: Deterministic single-pass byte/prefix scanner for whole-secret formats (25 rules across cloud, Git, LLM, payment, webhook, JWT, URL credentials, bearer tokens, Vault).
  4. Pass 3: Context-aware assignment scanner (`context_password`, `context_token`, `context_secret`, `context_key`) with Shannon entropy floors, benign/placeholder/code/UUID false-positive guards, and `#1794` anti-bypass guards (non-ASCII edge padding and `[REDACTED` prefix/suffix gluing).
- **Invariants:** Strictly linear O(N) runtime (zero backtracking regexes); exact `KNOWN_RULES` sentinel allowlist (30 rules); idempotent (`redact(redact(x)) == redact(x)`).

## 5. Prompt-Injection Fencing (`fence.rs`)

- **`fence_stored_data(content)`:** Wraps text in `<stored-data>\n...\n</stored-data>`. Strips invisible characters inside `<...>` tag spans and neutralises every case-insensitive `stored-data` token (including tokens split by invisible characters) to `stored\-data`.
- **`fence_untrusted_source(path, sha256, content)`:** Wraps text in `<untrusted_source path="..." sha256="...">\n...\n</untrusted_source>`. Sanitises `path` and `sha256` attributes (removing quotes, angle brackets, newlines, controls, invisible chars) and defangs case-insensitive `<untrusted_source`, `</untrusted_source`, `<system>`, `</system>`, `<instructions>`, and `</instructions>` sentinels -- even when separated by invisible characters or any ASCII whitespace including `\r` and `\n` -- by inserting `U+200B` immediately after `<`.

## 6. Archive & Document Extraction (`deflate.rs`)

- **Hard zip-bomb ceilings:** `MAX_ZIP_RAW_BYTES = 50 MiB`, `MAX_ZIP_UNCOMPRESSED_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 200`.
- **Path confinement:** ZIP entry paths containing absolute prefixes, drive letters, backslashes escaping root, NUL bytes, or `..` segments fail closed with `DeflateError`.
- **XML safety:** Text extraction performs streaming tag/entity stripping without DTD or external entity resolution (XXE impossible by construction).
- **PDF safety:** `extract_pdf_text` propagates `max_out` / zip-bomb `DeflateError` fail-closed immediately without falling back to raw inflate or returning empty success.

## 7. Networking, HTTP/1.1, SSRF & OS Tools (`http.rs`, `ssrf.rs`, `os_tools.rs`)

- **HTTP/1.1 (`http.rs`):**
  - Header ceilings: `MAX_HEADER_BYTES = 64 KiB`, `MAX_HEADER_COUNT = 128`, `MAX_LINE_BYTES = 8 KiB`.
  - Rejects `Content-Length` + `Transfer-Encoding` request smuggling and duplicate `Host` headers (RFC 9112 section 3.2).
  - `HostGuard` enforces a single valid loopback `Host` header (`localhost`, `127.0.0.1`, `[::1]`) when enabled.
  - Dual-level `AuthConfig` verifies Bearer tokens via SHA-256 + `ct_eq` (`Admin`, `ReadOnly`, `Public`).
  - Bounded worker thread pool with `catch_unwind` isolation per connection.
- **SSRF (`ssrf.rs`):**
  - Permits only `http://` and `https://`; forbids embedded userinfo (`user:pass@`), control bytes, and cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, etc.).
  - Blocks `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8` (unless `allow_loopback`), `169.254.0.0/16`, `172.16.0.0/12`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, IPv6 `::`, `::1` (unless `allow_loopback`), `fc00::/7`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`, IPv4-mapped `::ffff:0:0/96`, RFC 6052/8215 NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), and 6to4 (`2002::/16`).
  - Resolves DNS once and returns `ResolvedTarget` for pinned TCP / `curl --resolve` connections.
- **OS Tools (`os_tools.rs`):**
  - 5-state `ToolLedgerState`: `pass`, `fail`, `not_installed`, `unsupported_env`, `not_run`.
  - `run_with_deadline`: clears inherited environment (`env_clear`), preserves minimal safe vars, caps stdout/stderr, and terminates timed-out child processes.
  - `curl_request`: validates target via `ssrf::validate_and_resolve`, pins IP via `--resolve`, passes config/headers exclusively on stdin (`curl -K -`), enforces RFC 9110 `tchar` header-name and control-byte value checks, and writes `@`-prefixed bodies to a `0o600` temporary file (cleaned on drop) so `curl` cannot read arbitrary local files.

## 8. MCP JSON-RPC 2.0 Engine (`mcp.rs`)

- Transport: newline-delimited JSON-RPC 2.0 over stdio (`serve_stdio`, `serve_io`).
- Supported protocol versions (newest-first): `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`.
- Bounds: `MAX_LINE_BYTES = 4 MiB`; oversized lines and invalid UTF-8 lines are skipped/rejected without buffering unbounded memory or crashing the loop.
- Access control: `Access::ReadOnly` hides non-read-only tools from `tools/list` and refuses their invocation with `ErrorClass::PolicyDenied` (`-32003`).
- Error classes: `InvalidParams` (`-32602`), `NotFound` (`-32004`), `Conflict` (`-32009`), `PolicyDenied` (`-32003`), `Internal` (`-32603`).
- Panic isolation: every tool/resource dispatch runs inside `catch_unwind`.

## 9. CLI Interface (`cli.rs`)

```text
velum ready [--json]
velum redact [--mode redact|strict|off] [FILE|-]
velum hash [--tombstone] [FILE|-]
velum core-stamp [DIR] [--json]
velum embed-check <DIR> [--json]
velum ssrf-check [--allow-loopback] [--json] <URL>
velum --version
velum help
```

Exit codes: `0` success/match/allowed; `1` strict privacy rejection, embed-check mismatch, or SSRF block; `2` usage, UTF-8, or I/O error.
