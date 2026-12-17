# Changelog

## 0.2.0 (2026-12-18)

### Core Hashing, Stamping & Embedding
- Added `velum_core::stamp` (`stamp.rs`), implementing the frozen `sha256-c1` and `sha256` canonical stamping contract (`Scheme`, `canonicalise`, `Stamp`, `hash`, `verify`, `Verdict`, `CanonError`, `StampError`, plus `stamp::sha256` facade) on top of `super::crypto`, proved against `conformance/stamp-vectors.json` with zero other core dependencies.
- Replaced the SHA-256 compression loop in `velum_core::crypto` with a zero-copy, zero-allocation one-shot path and 8-round constant-indexed unrolling, and added `Sha256::finish`, `Sha256::finalize_hex`, and `sha256_hex_prefix` so every tool in the suite can share one SHA-256 implementation.
- Split non-secret unique identifiers from OS cryptographic randomness in `velum_core::crypto`: added `id_bytes` and `id_hex` (unique, not secret: for ids and temporary names; also backing `uuid_v7` and `http::generate_csp_nonce`), and restricted `random_bytes` and `random_hex` to the operating system's generator (`/dev/urandom` on Unix), returning `io::ErrorKind::Unsupported` on platforms where `std` exposes no OS cryptographic source (such as Windows).
- Added full and subset embedding support to `velum embed-check <DIR>`: checks per-file hashes against `conformance/core-stamps.txt`, verifies every sibling `super::<module>` dependency is present, validates subset `mod.rs` manifests (only `//` line comments, bare allow-listed attributes without strings/chars/block comments/`=`/`path`/`cfg_attr`/`doc`/macros, and `[pub] mod <present>;`), prints the matched release and copy kind, and fails when any core file changes without updating the ledger.
- Added `velum core-stamp --ledger [--release <LABEL>]` to print release ledger blocks in one command, preserved `0.1.0` in `conformance/core-stamps.txt` alongside its per-file hashes, and rewrote `docs/EMBEDDING.md` for full and subset copies.
- Added per-subcommand `--help` / `-h` (and `velum help <subcommand>`) exiting `0`, `velum redact --explain` / `--json` reporting matched rule names and byte offsets, and file paths in `velum redact` / `velum hash` read errors.

### Security Hardening & Linear-Time Fixes
- **Removed `os_tools::curl_request` and `build_curl_stdin_config`:** Removed the outbound `curl` HTTP helper from the core (no tool in the suite makes outbound network or model calls; lost: `os_tools::curl_request` and `os_tools::build_curl_stdin_config`).
- **Bounded subprocess deadlines (`os_tools.rs`):** `run_with_deadline` now bounds pipe draining to `timeout` on every exit path (including when a parent exits early while a grandchild holds stdout/stderr open), uses `process_group(0)` + bounded `kill -KILL -<pid>` on Unix and bounded `taskkill /F /T` + `Child::kill()` on Windows, and never blocks in an unbounded thread join past the deadline.
- **SSRF validation (`ssrf.rs`):** Blocked RFC 8215 Local-Use NAT64 `64:ff9b:1::/48` unconditionally, rejected non-ASCII hosts before DNS resolution, added BSD non-dotted IPv4 literal detection (`2130706433`, `0177.0.0.1`, `0x7f000001`, `127.1`) plus `[::1].` and `*.localhost.localdomain` checks to standalone `is_blocked_hostname`, and fixed `ResolvedTarget::curl_resolve_arg` to bracket IPv6 hosts and addresses (`[::1]:8080:[::1]`).
- **Privacy redaction (`privacy.rs` and `privacy_*.rs`):** Fixed secret detection after JSON and URL escape sequences (`\n`, `\r`, `\t`, `\xHH`, `\uHHHH`, `%HH`) across all token classes, escaped JSON password fields (`\"password\":\"...\"`), chained assignments (`=`, `="quoted"`, `:`, spaced `=`) with any inner identifier (`secret: AWS_SECRET_ACCESS_KEY=...`, `secret: awsSecretAccessKey="..."`, `password: prod_key_2026: ...`, `secret: custom = ...`), and URL passwords containing `$`, `<`, `>`, `{`, `}`, `@`, `<RealSecret!>`, or JSON-escaped `\\` / `\"` / `\/`, in both redact and strict modes; settled output across bounded rescan rounds (`MAX_SETTLE_ROUNDS = 8`) so inputs such as `Authorization:Bearer a-----BEGIN PRIVATE KEY-----` leave no stray brackets and remain idempotent once settled; fixed a single-line quadratic PEM scan and added work-counted `4n/n` linearity tests; replaced external host-machine sample paths in `tests/adversarial_samples.rs` with self-contained synthetic fixtures under `tests/fixtures/privacy/`.
- **Prompt fencing & Unicode (`fence.rs`, `unicode*.rs`):** Preserved inner escaping when nesting `fence_stored_data` and `fence_untrusted_source` in any order or double-nesting either fence; expanded `is_invisible` to a sorted 30-range Unicode 15.1.0 `Default_Ignorable_Code_Point` + `Cf` + control table (covering `U+FFF9..=U+FFFB`, `U+180F`, `U+070F`, `U+13430..=U+1345F`, `U+E0000..=U+E0FFF`); replaced quadratic canonical combining-mark ordering in `tombstone_hash` with linear-time stable counting sort; documented exact pure-`std` NFKC subset boundaries.
- **HTTP, XML & TOML parsers (`http*.rs`, `deflate*.rs`, `toml*.rs`, `json*.rs`, `mcp*.rs`):** Rejected control and non-ASCII bytes in HTTP/1.1 request targets and header values with `400 Bad Request` and fixed non-ASCII byte-boundary slicing in `AuthConfig::verify_bearer` and TOML Unicode escapes; bounded XML entity scanning to 12 bytes and indexed TOML tables with hash maps during parsing and `deep_merge` to eliminate quadratic slowdowns.
- **Modularity:** Split large core modules (`privacy`, `unicode`, `deflate`, `toml`, `http`, `json`, `mcp`) into focused `<500`-line submodules while keeping every public API re-exported at its existing `velum_core::<module>::*` path.

## 0.1.0 (2026-12-14)

Initial clean-room, zero-dependency, pure-`std` Rust release (`rust-version = "1.83"`, `#![forbid(unsafe_code)]`, `Cargo.lock == 1` package).

### Core Modules & CLI
- Embeddable self-contained `src/velum_core/` (12 files: `mod.rs` + 11 modules with zero `crate::` imports):
  - `crypto.rs`: FIPS 180-4 SHA-256 and SHA-1, Castagnoli CRC32C, constant-time `ct_eq`, OS randomness, RFC 9562 UUIDv7, hex codec.
  - `unicode.rs`: 23-range invisible-character detection/stripping, pure-`std` NFKC normalisation, 6-pass fixpoint casefolding, `tombstone_hash`, Shannon entropy.
  - `json.rs`: strict RFC 8259 order-preserving JSON parser/serialiser (`MAX_NESTING_DEPTH = 128`).
  - `toml.rs`: TOML 1.0 parser, deep-merge, and 16-key `UNTRUSTED_PROJECT_KEYS` sanitiser.
  - `deflate.rs`: RFC 1951 DEFLATE / RFC 1950 zlib inflate, zip-bomb-capped ZIP reader/writer, XXE-impossible XML text, DOCX/XLSX/PDF extractors.
  - `privacy.rs`: ReDoS-proof 3-pass linear-time privacy DFA covering 30 exact rules, invisible-stripped projection, `#1794` anti-bypass guards, and `230` parity vectors.
  - `fence.rs`: `<stored-data>` and `<untrusted_source>` prompt-injection fencing.
  - `http.rs`: pure-`std` HTTP/1.1 parser/server with loopback `HostGuard`, CSP nonce generation, dual-level SHA-256 Bearer auth, and bounded threads.
  - `ssrf.rs`: IPv4/IPv6/mapped/NAT64/6to4 CIDR blocking, metadata hostname blocking, and single-resolution DNS IP pinning.
  - `mcp.rs`: newline-delimited JSON-RPC 2.0 MCP stdio server engine (`MAX_LINE_BYTES = 4 MiB`, `Access::ReadOnly` enforcement, `<stored-data>` fencing, `catch_unwind` isolation, plus `serve_io` for direct stream testing).
  - `os_tools.rs`: 5-state `ToolLedgerState`, bounded-deadline subprocess runner with cleared environment, and stdin-only SSRF-pinned `curl -K -`.
- CLI (`velum`): `ready`, `redact`, `hash`, `core-stamp`, `embed-check`, `ssrf-check`, `--version`, `help`.

### Pre-Release Adversarial Hardening Fixes
- **`os_tools.rs` (`curl_request` `@file` exfiltration + header validation):** Routed `@`-prefixed request bodies through a `0o600` `TempBodyGuard` temporary file so `curl -K -` cannot exfiltrate local filesystem paths via `data-binary = "@/..."`, and added strict RFC 9110 `tchar` header-name and control-byte header-value validation.
- **`deflate.rs` (PDF zlib zip-bomb fail-open):** Fixed `extract_pdf_text` to propagate `max_out` `DeflateError` fail-closed immediately rather than swallowing zip-bomb errors via `.or_else(|_| inflate_raw(...))`.
- **`http.rs` (duplicate `Host` header smuggling):** Rejected duplicate `Host` headers per RFC 9112 section 3.2 in `parse_http_request` and enforced single-`Host` verification in `HostGuard`.
- **`privacy.rs` (`#1794` URL credential smuggling, composite Pass2/Pass3 idempotency, and real-corpus false positives):** Tightened `match_url_credentials` to exact `KNOWN_RULES` sentinel matching (`is_exact_redacted_sentinel`), fixed composite Pass2-inside-Pass3 values so `redact(redact(x)) == redact(x)` holds unconditionally while keeping all `#1794` gluing attacks blocked, and eliminated unquoted Go/Python code false positives surfaced during a 400-file polyglot/COBOL sweep.
- **`fence.rs` (newline-split prompt sentinel bypass):** Updated `fence_untrusted_source` sentinel scanning to skip all ASCII whitespace (`is_ascii_whitespace()`) rather than only spaces and tabs, neutralising `<\n/untrusted_source>`, `<\r\nsystem>`, and `<\ninstructions>`.
- **`mcp.rs` (raw hostile-frame testability):** Exposed `serve_io<R: BufRead, W: Write>` (called by `serve_stdio`) to verify recovery on raw non-UTF-8 byte streams and `> 4 MiB` oversized frames.

### Verification
- Hardened `v0.1.0` core stamp (`conformance/core-stamps.txt`): `4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae`.
- `68/68` tests passing (`52` unit + `5` `adversarial_samples` + `6` `net_mcp` + `2` `privacy` [230 vectors + ReDoS] + `3` `zero_deps`), `0` clippy warnings, `Cargo.lock == 1` package.
