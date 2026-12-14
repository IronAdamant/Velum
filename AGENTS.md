# Velum - Agent Guide

Single-file reference for AI coding agents working in or integrating with `Velum` (`v0.1.0`).

## Purpose & Suite Role

Velum is the **zero-dependency, pure-`std` security, parsing, compression, networking, and MCP protocol foundation** shared across `Mnema`, `Atlas`, and future IronAdamant / Mem-Harness pure-`std` Rust crates.

- **Single-owner boundary:** Velum owns order-preserving RFC 8259 JSON, TOML 1.0 + untrusted project-key stripping, FIPS 180-4 SHA-256/SHA-1/CRC32C/UUIDv7/`ct_eq`, 23-range invisible Unicode + NFKC + fixpoint casefold tombstones, zip-bomb-safe DEFLATE/ZIP/DOCX/XLSX/PDF extraction, ReDoS-proof 3-pass privacy DFA, `<stored-data>` / `<untrusted_source>` prompt fencing, loopback-guarded HTTP/1.1 serving, SSRF IP/CIDR/NAT64 pinning, JSON-RPC 2.0 MCP stdio serving, and 5-state `ToolLedger` / stdin-only `curl -K -` OS-tool execution.
- **What Velum MUST NOT duplicate:**
  - `sigillum`: canonical `sha256-c1` stamps, file manifests, detached OpenSSH signature verification (`verify-sig`).
  - `mnema`: vector indices, WAL/snapshot persistence, rooms, bitemporal memory recall, or tandem sync.
  - `atlas`: CSR graphs, SCIP/code/COBOL/SQL extractors, Leiden clustering, or graph exports.
  - `stele`, `wikifier`, `chisel`, `trammel`, `probatio`, `hub`, `relatum`, `libellus`, `adsertio`, `vigil`: any domain state, AST analysis, coordination seals, or note storage.
- **Authority documents:** [SPEC.md](SPEC.md) is the normative specification. [docs/EMBEDDING.md](docs/EMBEDDING.md) defines verbatim `src/velum_core/` embedding and `velum embed-check`.

## Architecture & Module Map

### Crate Roots & CLI (`src/`)
- `src/lib.rs` - Library root (`#![forbid(unsafe_code)]`), re-exports `cli`, `embed`, `ready`, `velum_core`, `VERSION`.
- `src/main.rs` - `velum` CLI binary entrypoint (`#![forbid(unsafe_code)]`).
- `src/cli.rs` - CLI dispatcher (`ready`, `redact`, `hash`, `core-stamp`, `embed-check`, `ssrf-check`, `--version`, `help`) and exit codes (`0`/`1`/`2`).
- `src/embed.rs` - Deterministic CRLF-normalised SHA-256 stamping (`COMPILED_CORE_FILES`, `compute_stamp`, `compiled_core_stamp`, `dir_core_stamp`, `check_embedded_dir`).
- `src/ready.rs` - `velum ready [--json]` Mem-Harness readiness contract (`store: "stateless"`).

### Self-Contained Embeddable Core (`src/velum_core/`, 12 `.rs` files)
- `src/velum_core/mod.rs` - Module index for the 11 core modules.
- `src/velum_core/crypto.rs` - SHA-256, SHA-1, CRC32C (`0x82F63B78`), `ct_eq`, `random_bytes`, `random_hex`, UUIDv7, hex codec.
- `src/velum_core/unicode.rs` - 23-range `is_invisible` / `strip_invisible`, `nfkc_normalize`, 6-pass `casefold_fixpoint`, `tombstone_hash`, `shannon_entropy`.
- `src/velum_core/json.rs` - Strict RFC 8259 `JsonValue` parser/serialiser (`MAX_NESTING_DEPTH = 128`, order-preserving `Object`).
- `src/velum_core/toml.rs` - TOML 1.0 `TomlValue` parser, `deep_merge`, `get_path`, `UNTRUSTED_PROJECT_KEYS` (16 keys), `strip_untrusted_project_keys`.
- `src/velum_core/deflate.rs` - RFC 1951 DEFLATE, RFC 1950 zlib, ZIP reader/writer (`MAX_ZIP_RAW_BYTES = 50 MiB`, `MAX_ZIP_UNCOMPRESSED_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 200`), XXE-impossible XML text, DOCX/XLSX/PDF text extractors.
- `src/velum_core/privacy.rs` - ReDoS-proof 3-pass linear-time DFA (`PrivacyMode::Redact`, `Strict`, `Off`), 30 `KNOWN_RULES`, invisible-stripped `CleanView` projection, `#1794` anti-bypass, `sanitize_label`.
- `src/velum_core/fence.rs` - `fence_stored_data` and `fence_untrusted_source` prompt-injection defanging (including ASCII whitespace/newline-split sentinels).
- `src/velum_core/http.rs` - HTTP/1.1 parser (`MAX_HEADER_BYTES = 64 KiB`, `MAX_HEADER_COUNT = 128`, `MAX_LINE_BYTES = 8 KiB`, duplicate `Host` rejection), `HttpResponse`, `HostGuard` (`check_host_header`), `generate_csp_nonce`, dual-level `AuthConfig`/`AuthLevel`, bounded-thread `HttpServer`.
- `src/velum_core/ssrf.rs` - `validate_url_syntax`, `is_blocked_hostname`, `is_blocked_ip` (IPv4/IPv6/mapped/NAT64/6to4), `validate_and_resolve`, `ResolvedTarget::curl_resolve_arg`.
- `src/velum_core/mcp.rs` - JSON-RPC 2.0 MCP stdio engine (`serve_stdio`, `serve_io`, `handle_jsonrpc_line`, `MAX_LINE_BYTES = 4 MiB`, `SUPPORTED_PROTOCOL_VERSIONS`, `Access`, `ErrorClass`, `McpHandler`, `ToolResult::ok_fenced`).
- `src/velum_core/os_tools.rs` - 5-state `ToolLedgerState`, `ToolLedgerEntry`, `probe_binary`, `run_with_deadline` (cleared env + bounded output), `build_curl_stdin_config`, `curl_request` (SSRF-pinned `--resolve`, stdin-only `-K -`, RFC 9110 `tchar` header checks, `0o600` temp file for `@`-prefixed bodies).

### Conformance & Tests (`conformance/`, `tests/`)
- `conformance/core-stamps.txt` - Append-only release stamp ledger (`0.1.0  4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae`).
- `tests/zero_deps.rs` - Enforces empty dependency tables, no `[target.*]`, `Cargo.lock == 1` (`velum`), `#![forbid(unsafe_code)]`, exactly 12 files in `src/velum_core/`, and zero `crate::` references inside `src/velum_core/`.
- `tests/privacy.rs` + `tests/privacy-vectors.json` - 230 parity vectors + linear-time ReDoS stress tests.
- `tests/net_mcp.rs` - SSRF, HTTP/1.1, HostGuard, auth, CSP nonce, MCP stdio/ReadOnly/fencing, OS-tool deadline/curl, and CLI/embed-check integration tests.
- `tests/adversarial_samples.rs` - Real-corpus privacy sweep, JSON/TOML torture, prompt-fencing breakouts, zip-bomb/traversal/XXE/PDF torture, SSRF/HTTP smuggling/`curl` `@file`/MCP hostile-frame tests (gracefully skips local sample dirs when absent on CI).

## Hard Invariants

1. **Zero external crates:** `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` must stay empty, no `[target.*]` sections, and `Cargo.lock` must hold strictly `1` package (`velum`). Verified by `tests/zero_deps.rs`.
2. **No unsafe code:** Every crate root (`src/lib.rs`, `src/main.rs`) must declare `#![forbid(unsafe_code)]`.
3. **Rust 1.83 MSRV:** Pinned via `rust-toolchain.toml` (`1.83.0`) and `Cargo.toml` (`rust-version = "1.83"`, `edition = "2021"`).
4. **Verbatim self-contained core:** Files in `src/velum_core/` may import ONLY `std` and `super::*` (never `crate::`). Any edit to `src/velum_core/*.rs` changes the core stamp (`4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae`), requires updating `conformance/core-stamps.txt`, and requires re-syncing `Mnema/src/velum/` and `Atlas/src/velum/` plus their `VELUM_EXPECTED_STAMP` constants.
5. **Fail-closed security policies:**
   - Privacy DFA: strictly linear O(N), idempotent (`redact(redact(x)) == redact(x)`), exact `KNOWN_RULES` sentinel matching (defeating `#1794` prefix/suffix gluing and URL credential smuggling).
   - DEFLATE/ZIP/PDF: never fall back past `max_out` / zip-bomb `DeflateError`; reject absolute paths and `..` in ZIP entries.
   - HTTP/1.1: reject duplicate `Host` headers (RFC 9112 section 3.2), `Content-Length` + `Transfer-Encoding` smuggling, and non-loopback `Host` headers when `HostGuard` is enabled.
   - SSRF & `curl`: validate and DNS-pin once before invocation; pass headers/tokens via stdin (`curl -K -`), validate header names with RFC 9110 `tchar` rules, and route `@`-prefixed request bodies through a `0o600` temp file so `curl` never reads local filesystem paths.
   - Prompt fencing: strip invisible characters inside tags and skip all ASCII whitespace (including `\r`/`\n`) when defanging prompt sentinels.
6. **House style:** Docs use Australian spelling (`canonicalise`, `normalise`, `licence`) and plain ASCII (no em-dashes).

## CLI Contract

```sh
velum ready [--json]
velum redact [--mode redact|strict|off] [FILE|-]
velum hash [--tombstone] [FILE|-]
velum core-stamp [DIR] [--json]
velum embed-check <DIR> [--json]
velum ssrf-check [--allow-loopback] [--json] <URL>
velum --version | -V | version
velum help | --help | -h
```

- Exit codes: `0` = ok / match / allowed; `1` = strict privacy rejection / embed-check mismatch / SSRF blocked; `2` = unknown subcommand, invalid flag, non-UTF-8 input, or I/O failure.
- Velum ships only the `velum` CLI binary (no standalone MCP server; `velum_core::mcp` is embedded by `mnema-mcp` and `atlas-mcp`).

## Build, Lint & Test Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Verified `v0.1.0` receipt: `68/68` tests green (`52` unit + `5` adversarial + `6` `net_mcp` + `2` `privacy` + `3` `zero_deps`), `0` clippy warnings, `Cargo.lock == 1` package.

## Gotchas & Safety Notes

- **Core sync coupling:** If you ever add a new file to `src/velum_core/`, you MUST add it to `COMPILED_CORE_FILES` in `src/embed.rs`, update the `12`-file assertion in `tests/zero_deps.rs`, record the new stamp in `conformance/core-stamps.txt`, and mirror the exact files to every downstream consumer (`Mnema`, `Atlas`).
- **CRLF checkouts on Windows:** `embed::compute_stamp` normalises `\r\n` to `\n` before hashing each `.rs` file so `embed-check` produces identical stamps across Linux, macOS, and Windows.
- **No secrets on argv:** Never pass bearer tokens or API keys as `curl` command-line arguments; always route them through `os_tools::curl_request` (`curl -K -` stdin config).
- **MCP hostile streams:** Use `mcp::serve_io` in tests to exercise raw non-UTF-8 byte sequences and `> 4 MiB` oversized line skipping without spawning subprocesses.
