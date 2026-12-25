# Velum Specification

Normative contract for `velum` and its embeddable pure-`std` core (`src/velum_core/`).

## 1. Design Principle & Crate Invariants

Velum provides hashing, canonical stamping, security, codec, compression, networking, and MCP protocol primitives for standalone zero-dependency Rust tools (`Mnema`, `Atlas`, `Praxis`, and sibling IronAdamant / Mem-Harness crates).

1. **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are empty; no `[target.*]` dependency tables; `Cargo.lock` contains strictly 1 package (`velum`).
2. **No unsafe code:** `#![forbid(unsafe_code)]` on every crate root.
3. **Self-contained core:** Every file under `src/velum_core/` imports strictly `std` and sibling `super::*` modules (zero `crate::` references). Every `.rs` file stays under 500 code lines.
4. **No outbound network or model calls:** Velum's core makes no outbound network requests and invokes no remote model APIs.
5. **Fail-closed default:** Ambiguous syntax, oversized payloads, hostile headers, blocked IP ranges, zip bombs, and unknown flags return structured errors rather than silently degrading.

## 2. Core Stamp Format & Subset Embedding (`embed.rs`, `embed_deps.rs`)

A Velum core directory stamp deterministically fingerprints `*.rs` files directly inside a directory:

1. Enumerate all regular `*.rs` files directly inside the directory.
2. Sort filenames ascending by UTF-8 byte order (`Ord` on `String`).
3. For each file, normalise every CRLF (`0x0D 0x0A`) sequence to LF (`0x0A`) and compute lowercase hex SHA-256 (`file_hash`).
4. Feed `<filename>\0<file_hash>\n` for each file in sorted order into a single SHA-256 hasher.
5. Encode the final 32-byte digest as 64 lowercase hex digits (`combined_sha256`).

`conformance/core-stamps.txt` is an append-only ledger recording both the combined release stamp (`<release>  <combined_sha256>`) and every per-file hash (`<release>/<filename>  <file_hash>`). `velum core-stamp --ledger [--release <label>]` emits a release block in this format.

`velum embed-check <DIR>` verifies both full copies and subset copies against `conformance/core-stamps.txt`:
- Checks every present file against a release's per-file hashes (preferring the newest matching release).
- Parses Rust source outside comments and string literals to verify every sibling `super::<module>` dependency referenced by a present file is also present in `<DIR>`.
- For a full copy, checks `mod.rs` by exact hash. For a strict subset copy, allows a `mod.rs` containing only `//` line comments, allow-listed bare attributes (`allow`, `warn`, `deny`, `forbid`, `expect`, `cfg` with identifier/paren/comma/`::` tokens only -- zero strings, chars, block comments, `=`, `path`, `cfg_attr`, `doc`, or macros), and `[pub] mod <present>;` declarations.
- Exits `0` printing the matched release and copy kind (`full` or `subset`), or exits `1` naming every modified, extra, or missing file.

## 3. Crypto, Canonical Stamps, Codecs & Unicode

- **Crypto (`crypto.rs`, zero sibling dependencies):**
  - Unrolled FIPS 180-4 SHA-256 (`Sha256::{new, update, finalize, finish, finalize_hex}`, `sha256`, `sha256_hex`, `sha256_hex_prefix`) and SHA-1 (`Sha1`, `sha1_hex`).
  - Castagnoli CRC32C (`0x82F63B78`: `crc32c`, `crc32c_update`).
  - Constant-time byte-slice equality (`ct_eq`).
  - Lowercase hex codec (`hex_encode`, `hex_decode`).
  - **Honest randomness split:**
    - `id_bytes(len)` and `id_hex(bytes)` produce unique, non-secret bytes (counter + PID + clock + `RandomState` + SHA-256) for ids and temporary filenames on all platforms. `uuid_v7()` uses `id_bytes(10)` for monotonic, non-secret record ids.
    - `random_bytes(len)` and `random_hex(bytes)` read strictly from the operating system's cryptographic generator (`/dev/urandom` on Unix). Where Rust `std` exposes no OS cryptographic source without `unsafe` (such as Windows), they return `Err(io::ErrorKind::Unsupported)` and never fall back to `id_bytes`.
- **Canonical Stamps (`stamp.rs`, depends only on `super::crypto`):**
  - Frozen schemes `Scheme::C1` (`sha256-c1`: UTF-8 validation, strip leading UTF-8 BOMs, normalise CRLF/CR to LF, strip trailing ASCII spaces/tabs per line, drop trailing blank lines, ensure single trailing LF if non-empty) and `Scheme::Raw` (`sha256`: exact bytes).
  - Public API: `Scheme`, `CanonError`, `canonicalise`, `Stamp`, `StampError`, `hash`, `Verdict`, `verify`, plus compatibility `stamp::sha256::{Sha256, digest, hex}`. Verified against `conformance/stamp-vectors.json`.
- **JSON (`json.rs`, `json_parse.rs`):** Strict RFC 8259 grammar, order-preserving objects, `MAX_NESTING_DEPTH = 128`, UTF-16 surrogate pair decoding, `NaN`/`Infinity` forbidden, trailing non-whitespace bytes forbidden.
- **TOML (`toml.rs`, `toml_parse.rs`, `toml_scalar.rs`):** Linear-time TOML 1.0 tables (hash-indexed while preserving insertion order), arrays of tables, dotted keys, inline tables, multiline strings, `MAX_NESTING_DEPTH = 128`, non-ASCII safe Unicode escape parsing. `strip_untrusted_project_keys` recursively strips all 16 security-sensitive keys (`write`, `import`, `recall_boost`, `write_policy`, `admin_policy`, `server`, `auth`, `privacy`, `hooks`, `upgrade`, `models`, `embedder_url`, `llm_api_key`, `database_url`, `allow_mcp_dream_apply`, `allow_mcp_bulk_delete`) before merging project-local config.
- **Unicode (`unicode.rs`, `unicode_nfkc.rs`, `unicode_tables.rs`):**
  - `is_invisible`: sorted 30-range predicate derived from Unicode 15.1.0 `Default_Ignorable_Code_Point` + `General_Category=Cf` + C0/DEL/C1 controls (excluding `\t`, `\n`, `\r`) + `U+2800` + `U+13430..=U+1345F` + `U+E0000..=U+E0FFF` (covering `U+FFF9..=U+FFFB`, `U+180B..=U+180F`, `U+070F`, bidi controls, zero-width spaces/joiners, variation selectors, and tag characters).
  - `nfkc_normalize`: pure-`std` NFKC subset normalisation with linear-time stable canonical combining-mark ordering (counting sort on long runs). Folds Hangul, fullwidth ASCII/punctuation, compatibility spaces, circled/math ASCII, Latin ligatures, superscripts/subscripts, Roman numerals, fractions, selected letterlike symbols, and common Latin/Greek/Cyrillic pairs; does not fold halfwidth katakana, squared CJK units (such as `㎏`), CJK compatibility ideographs, Arabic ligatures, or mathematical Greek.
  - `tombstone_hash(s)`: `strip_invisible` -> `nfkc_normalize` -> `casefold_fixpoint` (up to 6 iterations) -> collapse/trim whitespace -> lowercase SHA-256 hex.

## 4. Privacy Redaction (`privacy.rs` and `privacy_*.rs`)

- **Modes:** `Redact` (replace matches with `[REDACTED:<rule>]`), `Strict` (same replacement plus `rejected = true` if any finding occurs), `Off` (no-op).
- **Linear 3-Pass Pipeline:**
  1. Invisible-stripped projection (`CleanView`) mapping clean offsets back to exact original UTF-8 byte offsets.
  2. Pass 1: DoS-bounded linear PEM private key block scanner.
  3. Pass 2: Deterministic single-pass byte/prefix scanner for whole-secret formats (25 rules across cloud, Git, LLM, payment, webhook, JWT, URL credentials, bearer tokens, Vault), recognising JSON/URL escape sequences (`\n`, `\r`, `\t`, `\xHH`, `\uHHHH`, `%HH`) as word boundaries.
  4. Pass 3: Context-aware assignment scanner (`context_password`, `context_token`, `context_secret`, `context_key`), including escaped JSON fields (`\"password\":\"...\"`) and chained unquoted assignments (`secret: AWS_SECRET_ACCESS_KEY=...`), with Shannon entropy floors, benign/placeholder/code/UUID false-positive guards, non-ASCII edge padding, and glued `[REDACTED` marker guards.
- **Settling & Idempotency:** Rescans redacted output up to `MAX_SETTLE_ROUNDS` (8) rounds so settled outputs satisfy `redact(redact(x).text).text == redact(x).text` (including bearer headers, assignments, and URL credentials adjacent to PEM private key blocks); only a contrived input chaining more than 8 cascading newly exposed matches can stop at the round cap. Exact `KNOWN_RULES` sentinel allowlist (30 rules).

## 5. Prompt-Injection Fencing (`fence.rs`)

- **`fence_stored_data(content)`:** Wraps text in `<stored-data>\n...\n</stored-data>`. Strips invisible characters only inside `stored-data` tag spans and neutralises every case-insensitive `stored-data` token (including tokens split by invisible characters) to `stored\-data`.
- **`fence_untrusted_source(path, sha256, content)`:** Wraps text in `<untrusted_source path="..." sha256="...">\n...\n</untrusted_source>`. Sanitises `path` and `sha256` attributes (removing quotes, angle brackets, newlines, controls, invisible chars) and defangs case-insensitive `<untrusted_source`, `</untrusted_source`, `<system>`, `</system>`, `<instructions>`, and `</instructions>` sentinels -- even when separated by invisible characters or any ASCII whitespace including `\r` and `\n` -- by inserting `U+200B` immediately after `<`.
- **Nested fences:** Nesting `fence_stored_data` around `fence_untrusted_source`, the reverse order, or double-nesting either fence preserves inner escaping so raw closing or role tags never reappear.

## 6. Archive & Document Extraction (`deflate.rs`, `deflate_*.rs`)

- **Hard zip-bomb ceilings:** `MAX_ZIP_RAW_BYTES = 50 MiB`, `MAX_ZIP_UNCOMPRESSED_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 200`.
- **Path confinement:** ZIP entry paths containing absolute prefixes, drive letters, backslashes escaping root, NUL bytes, or `..` segments fail closed with `DeflateError`.
- **XML safety:** Text extraction performs linear-time streaming tag/entity stripping (entity scan capped at 12 bytes) without DTD or external entity resolution (XXE impossible by construction).
- **PDF safety:** `extract_pdf_text` propagates `max_out` / zip-bomb `DeflateError` fail-closed immediately without falling back to raw inflate or returning empty success.

## 7. Networking, HTTP/1.1, SSRF & OS Tools (`http*.rs`, `ssrf.rs`, `os_tools.rs`)

- **HTTP/1.1 (`http.rs`, `http_parse.rs`):**
  - Header ceilings: `MAX_HEADER_BYTES = 64 KiB`, `MAX_HEADER_COUNT = 128`, `MAX_LINE_BYTES = 8 KiB`.
  - Rejects `Content-Length` + `Transfer-Encoding` request smuggling, duplicate `Host` headers (RFC 9112 section 3.2), and control or non-ASCII bytes in request targets and header values with `400 Bad Request`.
  - `HostGuard` enforces a single valid loopback `Host` header (`localhost`, `127.0.0.1`, `[::1]`) when enabled.
  - Dual-level `AuthConfig` verifies Bearer tokens via SHA-256 + `ct_eq` (`Admin`, `ReadOnly`, `Public`) without byte-slicing panics on non-ASCII inputs, inside `catch_unwind`.
  - `generate_csp_nonce` generates a 16-byte (32 hex char) per-response nonce via `id_hex`.
  - Bounded worker thread pool with `catch_unwind` isolation per connection.
- **SSRF (`ssrf.rs`):**
  - Permits only `http://` and `https://`; forbids non-ASCII hosts, embedded userinfo (`user:pass@`), control bytes, and cloud metadata hostnames (`metadata.google.internal`, `metadata.goog`, `instance-data`, etc.).
  - Blocks `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8` (unless `allow_loopback`), `169.254.0.0/16`, `172.16.0.0/12`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`, IPv6 `::`, `::1` (unless `allow_loopback`), `fc00::/7`, `fe80::/10`, `ff00::/8`, `2001:db8::/32`, IPv4-mapped `::ffff:0:0/96`, RFC 6052 NAT64 (`64:ff9b::/96`), RFC 8215 Local-Use NAT64 (`64:ff9b:1::/48`, blocked unconditionally), and 6to4 (`2002::/16`).
  - Resolves DNS once and returns `ResolvedTarget` (`curl_resolve_arg` brackets IPv6 hosts and IPv6 addresses).
- **OS Tools (`os_tools.rs`):**
  - 5-state `ToolLedgerState`: `pass`, `fail`, `not_installed`, `unsupported_env`, `not_run`.
  - `probe_binary`: checks `PATH` without spawning a process.
  - `run_with_deadline`: clears inherited environment (`env_clear`), preserves minimal safe vars, caps stdout/stderr, and bounds child execution and pipe draining (stdin, stdout, stderr) to `timeout` on every exit path (including when a parent exits early while a grandchild keeps a pipe open). On Unix, puts the child in its own process group (`process_group(0)`) and sends `SIGKILL` to `-pgid`. On Windows (pure `std`, `#![forbid(unsafe_code)]`, no Win32 Job Object FFI), runs bounded `taskkill /F /T /PID <pid>` followed by `Child::kill()`; in restricted sandboxes where `taskkill` is blocked or after an early parent exit, direct child termination and on-time return still hold, though detached grandchildren may outlive the timeout.

## 8. MCP JSON-RPC 2.0 Engine (`mcp.rs`, `mcp_dispatch.rs`)

- Transport: newline-delimited JSON-RPC 2.0 over stdio (`serve_stdio`, `serve_io`).
- Supported protocol versions (newest-first): `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`.
- Bounds: `MAX_LINE_BYTES = 4 MiB`; oversized lines and invalid UTF-8 lines are skipped/rejected without buffering unbounded memory or crashing the loop.
- Access control: `Access::ReadOnly` hides non-read-only tools from `tools/list` and refuses their invocation with `ErrorClass::PolicyDenied` (`-32003`).
- Error classes: `InvalidParams` (`-32602`), `NotFound` (`-32004`), `Conflict` (`-32009`), `PolicyDenied` (`-32003`), `Internal` (`-32603`).
- Panic isolation: every tool/resource dispatch runs inside `catch_unwind`.

## 9. Shared v0.3.0 Suite Primitives (`root.rs`, `git_union.rs`, `health.rs`, `compact.rs`)

- **Dynamic Git-Root & `$HOME` Guard (`root.rs`, zero sibling dependencies):**
  - Strips Windows `\\?\` / `//?/` verbatim prefixes safely (`\\?\UNC\...` -> `\\...`, `\\?\C:\...` -> `C:\...`), sanitises NTFS trailing dots/spaces and `:stream` Alternate Data Streams (`sanitize_ntfs_path`, `has_ntfs_ads`), and normalises path separators (`normalize_separators`).
  - Hard-refuses `$HOME` (`USERPROFILE`, `HOME`, `HOMEDRIVE+HOMEPATH`, `<drive>:\Users\<user>`, `/Users/<user>`, `/home/<user>`, `/root`) and filesystem roots (`/`, `<drive>:\`, UNC share roots) unless `allow_home_root: true` is passed.
  - Discovers the nearest enclosing `.git` directory or linked worktree `gitdir:` file (`discover_git_root`) and selects the deepest valid git repo across `cwd` + `workspace_paths` while skipping `$HOME` and filesystem roots (`select_workspace_root`).
- **Law G4 File-Union Denominator (`git_union.rs`, depends on `super::json` and `super::root`):**
  - Runs `git --no-optional-locks ls-files --cached --others --exclude-standard -z` minus `--deleted -z` with `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, cleared `GIT_DIR`/`GIT_WORK_TREE`/`GIT_INDEX_FILE`, and `Stdio::null()`.
  - Deduplicates, sorts, normalises separators to `/`, verifies regular files with zero symlink/junction escape outside canonical repo root, preserves C/C++ headers (`.h`, `.hh`, `.hpp`, `.hxx`, `.inl`, `.ipp`), never exempts executable `tests/**` or `gates/**`, and emits fail-closed `DenominatorAccounting` (`scanned_file_count`, `skipped_file_count`, `skipped_rule_count`, `subprocess_exit_code`).
- **5-State Health & Readiness Envelope (`health.rs`, depends on `super::json`):**
  - Defines `HealthState`: `UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`, strictly distinct from verification `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) and rejecting ledger tokens in `parse` / `FromStr`.
  - Serialises and parses standard `ReadyEnvelope` (`tool`, `version`, `ready`, `health`, `state`, `summary`, `fix`, `behind_commits`, `analysed_at`) plus structured non-error `indexing_progress_json`.
- **Compact-By-Default Output Shaper (`compact.rs`, depends on `super::json`):**
  - Enforces `<= 2048` byte default payloads (configurable `max_bytes`), `verbose: bool` pass-through opt-in, Rust 1.83 UTF-8-safe `floor_char_boundary` / `truncate_utf8`, and explicit `truncated_count` + `verbose_hint` metadata across `shape_text`, `shape_json_items`, and `shape_json_object`.

## 10. CLI Interface (`cli.rs`, `cli_help.rs`)

```text
velum ready [--json]
velum redact [--mode redact|strict|off] [--explain] [--json] [FILE|-]
velum hash [--tombstone] [FILE|-]
velum core-stamp [DIR] [--json] [--ledger [--release <LABEL>]]
velum embed-check <DIR> [--json]
velum ssrf-check [--allow-loopback] [--json] <URL>
velum --version
velum help [SUBCOMMAND]
velum <subcommand> --help
```

Exit codes: `0` success/match/allowed/help; `1` strict privacy rejection, embed-check mismatch, or SSRF block; `2` usage, UTF-8, or I/O error (read errors name the file).
