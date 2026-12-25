# Velum - Agent Guide

Single-file reference for AI coding agents working in or integrating with `Velum`.

## Purpose & Suite Role

Velum is the **zero-dependency, pure-`std` hashing, canonical stamping, security, parsing, compression, networking, and MCP protocol foundation** shared across `Mnema`, `Atlas`, `Praxis`, and the IronAdamant / Mem-Harness pure-`std` Rust suite.

- **Single-owner boundary:** Velum owns unrolled FIPS 180-4 SHA-256, frozen `sha256-c1`/`sha256` canonical stamps (`stamp.rs`), SHA-1/CRC32C/`ct_eq`/`id_bytes`/`random_bytes`/UUIDv7, order-preserving RFC 8259 JSON, linear-time TOML 1.0 + untrusted project-key stripping, Unicode 15.1.0 invisible-character stripping + subset NFKC + linear canonical ordering + fixpoint casefold tombstones, zip-bomb-safe DEFLATE/ZIP/DOCX/XLSX/PDF extraction, linear-time 3-pass privacy redaction, nested-safe `<stored-data>` / `<untrusted_source>` prompt fencing, loopback-guarded HTTP/1.1 serving, SSRF IP/CIDR/NAT64 validation, JSON-RPC 2.0 MCP stdio serving, and 5-state `ToolLedger` / deadline-bounded subprocess execution.
- **What Velum MUST NOT duplicate:**
  - `sigillum`: file manifests, `SHA256SUMS` checking, diff comparison, detached OpenSSH signature verification (`verify-sig`).
  - `mnema`: vector indices, WAL/snapshot persistence, rooms, bitemporal memory recall, or tandem sync.
  - `atlas`: CSR graphs, SCIP/code/COBOL/SQL extractors, Leiden clustering, or graph exports.
  - `praxis`, `stele`, `wikifier`, `chisel`, `trammel`, `probatio`, `hub`, `relatum`, `libellus`, `adsertio`, `vigil`: domain state, AST analysis, coordination seals, or note storage.
  - Outbound network or model calls (`curl_request` was removed so no core module makes network or model calls).
- **Authority documents:** [SPEC.md](SPEC.md) is the normative specification. [docs/EMBEDDING.md](docs/EMBEDDING.md) defines full and subset `src/velum_core/` embedding and `velum embed-check`.

## Architecture & Module Map

### Crate Roots & CLI (`src/`)
- `src/lib.rs` - Library root (`#![forbid(unsafe_code)]`), re-exports `cli`, `cli_help`, `embed`, `embed_deps`, `ready`, `velum_core`, `VERSION`.
- `src/main.rs` - `velum` CLI binary entrypoint (`#![forbid(unsafe_code)]`).
- `src/cli.rs` + `src/cli_help.rs` - CLI dispatcher (`ready`, `redact`, `hash`, `core-stamp`, `embed-check`, `ssrf-check`, `--version`, `help`, `<subcommand> --help`) and exit codes (`0`/`1`/`2`).
- `src/embed.rs` + `src/embed_deps.rs` - CRLF-normalised SHA-256 stamping, `conformance/core-stamps.txt` ledger parsing/formatting, `super::<module>` dependency scanning, subset `mod.rs` validation, and `check_embedded_dir`.
- `src/ready.rs` - `velum ready [--json]` readiness contract (`store: "stateless"`).

### Self-Contained Embeddable Core (`src/velum_core/`, all files < 500 code lines)
- `mod.rs` - Module index for all core modules and submodules.
- `crypto.rs` - Unrolled SHA-256 (`Sha256`, `sha256`, `sha256_hex`, `sha256_hex_prefix`), SHA-1, CRC32C (`0x82F63B78`), `ct_eq`, `id_bytes`/`id_hex`/`uuid_v7` (unique, not secret), `random_bytes`/`random_hex` (OS `/dev/urandom` only; returns `Unsupported` on Windows), hex codec. Zero sibling dependencies.
- `stamp.rs` - Frozen `sha256-c1` / `sha256` canonical stamping (`Scheme`, `canonicalise`, `Stamp`, `hash`, `verify`, `Verdict`, `CanonError`, `StampError`, `stamp::sha256` facade). Depends only on `super::crypto`.
- `unicode.rs`, `unicode_nfkc.rs`, `unicode_tables.rs` - Unicode 15.1.0 `Default_Ignorable_Code_Point` + `Cf` + control `is_invisible`/`strip_invisible`, subset `nfkc_normalize` with linear canonical ordering, 6-pass `casefold_fixpoint`, `tombstone_hash`, `shannon_entropy`.
- `json.rs`, `json_parse.rs` - Strict RFC 8259 `JsonValue` parser/serialiser (`MAX_NESTING_DEPTH = 128`, order-preserving `Object`).
- `toml.rs`, `toml_parse.rs`, `toml_scalar.rs` - Linear-time TOML 1.0 `TomlValue` parser, `deep_merge`, `get_path`, `UNTRUSTED_PROJECT_KEYS` (16 keys), `strip_untrusted_project_keys`.
- `deflate.rs`, `deflate_zip.rs`, `deflate_ooxml.rs`, `deflate_pdf.rs` - RFC 1951 DEFLATE, RFC 1950 zlib, ZIP reader/writer (`MAX_ZIP_RAW_BYTES = 50 MiB`, `MAX_ZIP_UNCOMPRESSED_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 200`), linear-time XXE-impossible XML text, DOCX/XLSX/PDF text extractors.
- `privacy.rs`, `privacy_pem.rs`, `privacy_tokens.rs`, `privacy_tokens_helpers.rs`, `privacy_tokens_prefixes.rs`, `privacy_tokens_more.rs`, `privacy_tokens_urls.rs`, `privacy_context.rs`, `privacy_context_eval.rs`, `privacy_placeholders.rs` - Linear-time 3-pass redaction (`PrivacyMode::Redact`, `Strict`, `Off`), 30 `KNOWN_RULES`, escape-aware word boundaries, bounded settle-loop idempotency (`MAX_SETTLE_ROUNDS = 8`), `sanitize_label`.
- `fence.rs` - Nested-safe `fence_stored_data` and `fence_untrusted_source` prompt-injection defanging.
- `http.rs`, `http_parse.rs` - HTTP/1.1 parser (duplicate-`Host` and control/non-ASCII header rejection), `HttpResponse`, `HostGuard`, `generate_csp_nonce` (`id_hex`), dual-level `AuthConfig`/`AuthLevel` (non-ASCII safe), bounded-thread `HttpServer`.
- `ssrf.rs` - `validate_url_syntax` (ASCII hosts only), `is_blocked_hostname`, `is_blocked_ip` (IPv4/IPv6/mapped/NAT64 incl. unconditional `64:ff9b:1::/48`/6to4), `validate_and_resolve`, `ResolvedTarget::curl_resolve_arg` (IPv6 bracketed).
- `mcp.rs`, `mcp_dispatch.rs` - JSON-RPC 2.0 MCP stdio engine (`serve_stdio`, `serve_io`, `handle_jsonrpc_line`, `MAX_LINE_BYTES = 4 MiB`, `Access`, `ErrorClass`, `McpHandler`, `ToolResult::ok_fenced`).
- `os_tools.rs`, `os_tools_resolve.rs` - 5-state `ToolLedgerState`, `ToolLedgerEntry`, `probe_binary`, `resolve_command`, `resolve_trusted_ssh_keygen`, `resolve_trusted_git`, `resolve_trusted_sibling`, and `run_with_deadline` (cleared env, bounded output, deadline-bounded pipe draining on all exit paths, process-group `SIGKILL` on Unix, bounded trusted `taskkill /F /T` + `Child::kill()` on Windows; rejects `.cmd`/`.bat` wrappers for `ssh-keygen` and `git` and resolves `ssh-keygen` strictly from trusted OS locations, never caller `PATH`).
- `root.rs` - Dynamic nearest `.git` root discovery (`.git` dir and worktree `gitdir:` file), Windows `\\?\`/`//?/` verbatim stripping, NTFS trailing dot/space/ADS sanitisation, hard-refusal of `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`, `/home/*`, `/root`) and filesystem roots (`/`, `C:\`, UNC share roots) unless `allow_home_root: true`, plus `select_workspace_root`. Zero sibling dependencies.
- `git_union.rs`, `git_config.rs` - Law G4 working-tree file denominator (`git --no-optional-locks ls-files --cached --others --exclude-standard -z` minus `--deleted -z`), sorted/deduped, `/`-normalised, regular-file no-symlink-escape checked, preserving C/C++ headers (`.h/.hh/.hpp/.hxx/.inl/.ipp`) and executable `tests/**` & `gates/**`, pure-Rust Windows `windows_system_autocrlf_arg` (with UTF-8 BOM stripping, bare boolean keys, main-worktree `extensions.worktreeConfig` + `config.worktree`, and linked worktree `commondir` + `config.worktree`), plus fail-closed `DenominatorAccounting`. Depends on `super::git_config`, `super::json`, and `super::root`.
- `health.rs` - Unambiguous 5-state `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) strictly distinct from `ToolLedgerState`, plus `ReadyEnvelope` JSON serialiser/parser (`tool`, `version`, `ready`, `health`, `state`, `summary`, `fix`, `behind_commits`, `analysed_at`) and `indexing_progress_json`. Depends only on `super::json`.
- `compact.rs` - Compact-by-default output shaper (`DEFAULT_MAX_BYTES = 2048`, configurable `max_bytes`, `verbose: bool`, `truncated_count`, `verbose_hint`, UTF-8-safe `floor_char_boundary`/`truncate_utf8`, `shape_text`, `shape_json_items`, `shape_json_object`). Depends only on `super::json`.

### Conformance & Tests (`conformance/`, `tests/`)
- `conformance/core-stamps.txt` - Append-only release stamp ledger (combined + per-file hashes).
- `conformance/stamp-vectors.json` - Frozen canonical stamping conformance vectors.
- `tests/zero_deps.rs` - Enforces empty dependency tables, no `[target.*]`, `Cargo.lock == 1` (`velum`), `#![forbid(unsafe_code)]`, `src/velum_core/*.rs` matching `COMPILED_CORE_FILES`, and zero `crate::` references inside `src/velum_core/`.
- `tests/embed_ledger.rs` - Enforces `src/velum_core/` matches `conformance/core-stamps.txt`, full and subset `embed-check`, `core-stamp --ledger`, subcommand `--help`, `redact --explain`, and file-named read errors.
- `tests/crypto.rs`, `tests/stamp.rs` - Crypto and canonical-stamp conformance suites.
- `tests/privacy.rs` + `tests/privacy-vectors.json` + `tests/invisible_chars.rs` - Secret redaction vectors, escape-boundary and idempotency checks, invisible Unicode coverage across redaction and both fences.
- `tests/parsers.rs`, `tests/net_mcp.rs`, `tests/adversarial_samples.rs`, `tests/v03_root_git.rs`, `tests/v03_health_compact.rs`, `tests/mr2_regressions.rs` + `tests/fixtures/privacy/` - Linear-time parser checks, SSRF/HTTP/MCP/OS-tool tests, v0.3.x `root`/`git_union`/`health`/`compact`/`git_config` integration tests, and self-contained fixture sweeps.

## Hard Invariants

1. **Zero external crates:** `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` must stay empty, no `[target.*]` sections, and `Cargo.lock` must hold strictly `1` package (`velum`).
2. **No unsafe code:** Every crate root (`src/lib.rs`, `src/main.rs`) must declare `#![forbid(unsafe_code)]`.
3. **Rust 1.83 MSRV:** Pinned via `rust-toolchain.toml` (`1.83.0`) and `Cargo.toml` (`rust-version = "1.83"`, `edition = "2021"`).
4. **Verbatim self-contained core & ledger sync:** Files in `src/velum_core/` may import ONLY `std` and `super::*` (never `crate::`). Any edit to `src/velum_core/*.rs` fails `tests/embed_ledger.rs` until `conformance/core-stamps.txt` is updated via `velum core-stamp --ledger --release <label>`.
5. **Under 500 code lines per `.rs` file:** Keep every source file under 500 non-blank, non-comment lines.
6. **House style:** Docs use Australian spelling (`canonicalise`, `normalise`, `licence`) and plain ASCII (no em-dashes, no private labels).

## CLI Contract

```sh
velum ready [--json]
velum redact [--mode redact|strict|off] [--explain] [--json] [FILE|-]
velum hash [--tombstone] [FILE|-]
velum core-stamp [DIR] [--json] [--ledger [--release <LABEL>]]
velum embed-check <DIR> [--json]
velum ssrf-check [--allow-loopback] [--json] <URL>
velum --version | -V | version
velum help [SUBCOMMAND]
velum <subcommand> --help
```

- Exit codes: `0` = ok / match / allowed / help; `1` = strict privacy rejection / embed-check mismatch / SSRF blocked; `2` = unknown subcommand, invalid flag, non-UTF-8 input, or I/O failure.

## Build, Lint & Test Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```
