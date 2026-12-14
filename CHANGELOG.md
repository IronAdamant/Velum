# Changelog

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
