# Velum

**The shared safety curtain, canonical stamping, and protocol engine underneath Mnema, Atlas, Praxis, and the IronAdamant AI tooling suite.**

When you build several local-first tools for AI coding assistants -- one for long-term memory, one for codebase maps, and others for notes, stamps, and checks -- they all run into the same sharp edges. Every tool needs fast SHA-256 and canonical text stamping, secret scrubbing before writing text down, SSRF address validation, safe archive and document extraction, prompt-injection fencing, and strict JSON/TOML/HTTP/MCP parsing.

If each tool re-invents those defences separately, one fix in one repo leaves every other repo behind. If each tool pulls in dozens of third-party packages, you inherit hundreds of transitive dependencies and a fragile supply chain.

Velum solves both problems at once: one zero-dependency Rust core that tools embed in full or as a checked subset, verified with per-file SHA-256 stamps.

## Why It Matters (Plain English)

Think of Velum like a **standardised fireproof curtain and inspection kit** shared across every workshop on the same floor:

- **One fast SHA-256 and canonical stamping core:** Provides streaming and one-shot FIPS 180-4 SHA-256 plus frozen `sha256-c1` (canonical UTF-8 text) and `sha256` (exact byte) stamps so every tool in the suite shares one hashing implementation.
- **Scrubs secrets automatically, without stalling:** Before text is saved or indexed, Velum catches 30 classes of leaked credentials (private keys, cloud keys, GitHub/Stripe/OpenAI/Anthropic tokens, URL passwords, high-entropy assignments) in linear time, including secrets following JSON or URL escape sequences and chained key assignments.
- **Stops prompt-injection breakouts:** Whenever an AI assistant reads stored notes or repository files, Velum wraps them in `<stored-data>` or `<untrusted_source>` fences and neutralises closing or role tags hidden inside the content -- even across newlines, invisible Unicode format characters, or nested fences.
- **Checks URLs and IP addresses (SSRF):** Validates URL syntax, refuses non-ASCII hosts, blocks private, link-local, metadata, and NAT64-wrapped addresses (including `64:ff9b:1::/48`), resolves DNS once, and formats pinned addresses cleanly for both IPv4 and IPv6.
- **Reads office documents and PDFs safely:** Built-in DEFLATE, ZIP, XML, DOCX, XLSX, and PDF extractors refuse zip bombs (hard ceilings on raw size, uncompressed size, and 200x expansion ratio), refuse `../` archive path traversal, and never expand XML external entities (XXE).
- **Verifies full and subset downstream copies:** Full consumers (Mnema, Atlas, Praxis) copy the entire core directory; smaller tools copy only the modules they use (such as `crypto.rs` and `stamp.rs`). `velum embed-check <DIR>` checks every present file against the per-file release ledger and verifies every sibling `super::` dependency is present.

### Everyday Examples

- **Scrubbing a log or transcript before sharing:** Pipe any file through `velum redact` to replace leaked keys with `[REDACTED:<rule>]`, add `--explain` (or `--json`) to see each matched rule and byte offset, or pass `--mode strict` so any leaked credential exits with status `1`.
- **Testing whether a URL is safe:** Run `velum ssrf-check https://api.example.com/v1` to verify a URL resolves strictly to a public IP, or pass `--allow-loopback` when checking a local loopback endpoint.
- **Checking a sibling repo's embedded core:** Run `velum embed-check ../Mnema/src/velum` (full copy) or `velum embed-check ../Sigillum/src/velum` (subset copy) in CI to confirm it matches a recorded Velum release.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) first for the module map, core invariants, CLI contract, and build/lint/test commands.

### Overview & Guarantees

Velum is the zero-dependency, pure-`std` Rust security, hashing, stamping, parsing, compression, networking, and MCP protocol foundation shared by Mnema, Atlas, Praxis, and the wider IronAdamant / Mem-Harness suite.

- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`velum`).
- **Memory-safe & portable:** `#![forbid(unsafe_code)]` across every crate root; compiles cleanly on Rust `1.83` (`edition = "2021"`) on Linux, macOS, and Windows. MIT licence.
- **Self-contained embeddable core:** `src/velum_core/` (`mod.rs` plus focused modules under 500 code lines each) imports strictly `std` and sibling `super::*` modules -- zero `crate::` references -- so downstream crates embed either the whole directory or a valid subset and verify it against `conformance/core-stamps.txt`.
- **Stateless CLI:** `velum` never creates hidden stores, lockfiles, or background state.

### Architecture & `velum_core/` Modules

| Module family | Responsibilities & Key Guarantees |
| --- | --- |
| `crypto.rs` | Unrolled FIPS 180-4 SHA-256 (`Sha256`, `sha256`, `sha256_hex`, `sha256_hex_prefix`), SHA-1, Castagnoli CRC32C (`0x82F63B78`), constant-time equality (`ct_eq`), OS-only cryptographic randomness (`random_bytes`, `random_hex` -- returns `Unsupported` on platforms where `std` has no OS source), non-secret unique ids (`id_bytes`, `id_hex`, `uuid_v7`), lowercase hex codec. Zero sibling dependencies. |
| `stamp.rs` | Frozen canonical stamping contract (`Scheme::C1` `sha256-c1` and `Scheme::Raw` `sha256`, `canonicalise`, `Stamp`, `hash`, `verify`, `Verdict`, `CanonError`, `StampError`, plus `stamp::sha256` facade). Depends only on `super::crypto`. |
| `unicode.rs`, `unicode_nfkc.rs`, `unicode_tables.rs` | Sorted 30-range invisible-character table built from Unicode 15.1.0 `Default_Ignorable_Code_Point` + `General_Category=Cf` + controls (`U+13430..=U+1345F`, `U+E0000..=U+E0FFF`, `U+FFF9..=U+FFFB`, `U+180F`, `U+070F`, `U+2800`), pure-`std` NFKC subset normalisation (folds Hangul, fullwidth ASCII/punctuation, compatibility spaces, circled/math ASCII, Latin ligatures, superscripts/subscripts, Roman numerals, fractions, selected letterlike symbols, and common Latin/Greek/Cyrillic pairs; does not fold halfwidth katakana, squared CJK units, CJK compatibility ideographs, or Arabic ligatures), linear-time canonical combining-mark ordering, 6-pass fixpoint casefolding, `tombstone_hash`, Shannon entropy. |
| `json.rs`, `json_parse.rs` | Strict RFC 8259 JSON parser and serialiser with order-preserving objects (`Vec<(String, JsonValue)>`), `NaN`/`Infinity` rejection, `MAX_NESTING_DEPTH = 128`, UTF-16 surrogate pair decoding, trailing-data rejection. |
| `toml.rs`, `toml_parse.rs`, `toml_scalar.rs` | Pure-`std` linear-time TOML 1.0 parser, deep-merge, dotted-path lookup, and `strip_untrusted_project_keys` enforcing the 16-key `UNTRUSTED_PROJECT_KEYS` security denylist. |
| `deflate.rs`, `deflate_zip.rs`, `deflate_ooxml.rs`, `deflate_pdf.rs` | RFC 1951 DEFLATE and RFC 1950 zlib inflate, ZIP reader/writer, linear-time XXE-impossible XML text extractor, and DOCX/XLSX/PDF extractors with fail-closed zip-bomb limits (`MAX_ZIP_RAW_BYTES = 50 MiB`, `MAX_ZIP_UNCOMPRESSED_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 200`) and path-traversal refusal. |
| `privacy.rs`, `privacy_pem.rs`, `privacy_tokens*.rs`, `privacy_context*.rs`, `privacy_placeholders.rs` | Linear-time 3-pass scanner (`PrivacyMode::Redact`, `Strict`, `Off`) covering 30 exact rules across invisible-stripped projection views, PEM blocks, whole-secret prefixes, escape-aware boundaries (`\n`, `\xHH`, `\uHHHH`, `%HH`), entropy-gated context assignments, non-ASCII edge padding, and glued redaction-marker guards. Rescans redacted output up to 8 rounds so settled outputs are idempotent; only a contrived input chaining more than 8 cascading newly exposed matches can stop at the round cap. |
| `fence.rs` | Prompt-injection fencing (`fence_stored_data`, `fence_untrusted_source`) stripping invisible characters inside `stored-data` tags, neutralising `stored-data` variants, sanitising tag attributes, defanging whitespace/newline-split `<untrusted_source>`, `<system>`, and `<instructions>` sentinels, and preserving inner escaping across nested fences in any order. |
| `http.rs`, `http_parse.rs` | Pure-`std` HTTP/1.1 parser (rejecting control/non-ASCII header bytes and duplicate `Host` headers), response writer, loopback `HostGuard`, per-response CSP nonce (`id_hex`), dual-level Admin / Read-Only SHA-256 Bearer auth, and bounded-thread `HttpServer` with `catch_unwind` isolation. |
| `ssrf.rs` | URL syntax validation (rejecting non-ASCII hosts and embedded credentials), IPv4/IPv6 CIDR blocking (RFC 1918, CGNAT, link-local, metadata `169.254.169.254`, ULA, IPv4-mapped `::ffff:*`, RFC 6052 `64:ff9b::/96`, RFC 8215 `64:ff9b:1::/48`, 6to4), metadata hostname blocking, and single-resolution DNS pinning (`ResolvedTarget::curl_resolve_arg`, bracketing IPv6 hosts and addresses). |
| `mcp.rs`, `mcp_dispatch.rs` | Newline-delimited JSON-RPC 2.0 stdio MCP server engine (`serve_stdio`, `serve_io`, `handle_jsonrpc_line`) supporting protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`; `MAX_LINE_BYTES = 4 MiB`, `Access::ReadOnly` filtering & denial, automatic `<stored-data>` fencing, and `catch_unwind` panic isolation. |
| `os_tools.rs` | 5-state `ToolLedgerState` (`Pass`, `Fail`, `NotInstalled`, `UnsupportedEnv`, `NotRun`), `probe_binary`, and bounded-deadline subprocess runner (`run_with_deadline`) with cleared environment, deadline-bounded pipe draining on all exit paths, process-group `SIGKILL` on Unix, and bounded `taskkill /F /T` + `Child::kill()` on Windows (in restricted Windows sandboxes where `taskkill` is blocked or after an early parent exit, the direct child is terminated and the call returns on time, though detached grandchildren may outlive the timeout). |
| `root.rs` | Dynamic nearest `.git` root discovery (handling `.git` directories and linked worktree `gitdir:` files), Windows `\\?\` / `//?/` verbatim stripping, NTFS trailing dot/space and Alternate Data Stream sanitisation, hard-refusal of `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`, `/home/*`, `/root`) and filesystem roots (`/`, `C:\`, UNC share roots) unless `allow_home_root: true`, plus `select_workspace_root` picking the deepest valid git repo while skipping `$HOME` and roots. Zero sibling dependencies. |
| `git_union.rs` | Law G4 exact working-tree file denominator (`git --no-optional-locks ls-files --cached --others --exclude-standard -z` minus `--deleted -z` with `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `Stdio::null()`), sorted/deduped, `/`-normalised, regular-file no-symlink-escape verified, preserving C/C++ headers (`.h/.hh/.hpp/.hxx/.inl/.ipp`) and never exempting executable `tests/**` or `gates/**`, plus fail-closed `DenominatorAccounting` (`scanned_file_count`, `skipped_file_count`, `skipped_rule_count`, `subprocess_exit_code`). Depends on `super::json` and `super::root`. |
| `health.rs` | Unambiguous 5-state store/index `HealthState` (`UNINDEXED \| INDEXING \| READY_EMPTY \| READY \| ERROR`) strictly distinct from verification `ToolLedgerState`, plus standard `ReadyEnvelope` JSON serialiser/parser (`tool`, `version`, `ready`, `health`, `state`, `summary`, `fix`, `behind_commits`, `analysed_at`) and non-error `indexing_progress_json`. Depends only on `super::json`. |
| `compact.rs` | Compact-by-default response shaper (`DEFAULT_MAX_BYTES = 2048` or configurable `max_bytes`, `verbose: bool` opt-in, explicit `truncated_count` and `verbose_hint` metadata, Rust 1.83 UTF-8-safe `floor_char_boundary` / `truncate_utf8`, `shape_text`, `shape_json_items`, `shape_json_object`). Depends only on `super::json`. |

### CLI Quickstart

```sh
# Mem-Harness readiness probe
velum ready --json

# Redact secrets from stdin or a file (--mode redact|strict|off, --explain, --json)
printf 'token = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n' | velum redact --explain
velum redact --mode strict notes.md

# Compute raw SHA-256 or normalised tombstone SHA-256 (subset NFKC)
velum hash README.md
printf 'Legacy Secret Value' | velum hash --tombstone

# Print compiled-in core stamp, JSON detail, or conformance ledger lines
velum core-stamp --json
velum core-stamp --ledger --release 0.3.0

# Verify a full or subset embedded copy inside any sibling repo
velum embed-check ../Mnema/src/velum --json
velum embed-check ../Praxis/src/velum

# Validate a URL against SSRF policy and inspect resolved IP pinning
velum ssrf-check https://example.com --json
velum ssrf-check --allow-loopback http://[::1]:8080/health --json

# Per-subcommand help
velum redact --help
```

Exit codes: `0` = ok / matched / allowed / help, `1` = strict privacy rejection / embed-check mismatch / SSRF blocked, `2` = CLI usage, UTF-8, or I/O error.

### Embedding in Sibling Crates

Consumer crates copy either all of `src/velum_core/` (Mnema, Atlas, Praxis) or a subset such as `crypto.rs` + `stamp.rs` into `src/velum/`, pin the hashes in `tests/velum_copy.rs`, and verify freshness with `velum embed-check`. See [docs/EMBEDDING.md](docs/EMBEDDING.md) and [SPEC.md](SPEC.md) for full and subset embedding recipes and CRLF normalisation rules.

### Inside IronAdamant / Mem-Harness

Velum is the **shared zero-dependency core foundation** -- it does not replace any domain tool:

- **Sigillum** owns file manifests, `SHA256SUMS` verification, diff comparison, and detached OpenSSH signature verification (`verify-sig`), sharing Velum's `crypto.rs` + `stamp.rs` hashing contract.
- **Mnema** embeds `src/velum_core/` as `src/velum/` for privacy redaction, Unicode tombstones, TOML/JSON codecs, HTTP/MCP serving, and OS-tool probing/execution.
- **Atlas** embeds `src/velum_core/` as `src/velum/` for DOCX/XLSX/PDF DEFLATE extraction, privacy redaction, prompt fencing, HTTP/MCP serving, and 5-state `tool_ledger` reporting.
- **Praxis** embeds `src/velum_core/` as `src/velum/` for privacy redaction, Unicode tombstones, TOML/JSON codecs, `<stored-data>` fencing, MCP serving, canonical stamps, and OS-tool probing/execution.
- **Relatum, Libellus, Adsertio, CoordinationHub, Stele, Chisel, Trammel, Probatio, Wikifier** can embed only the subset they need (`crypto.rs`, `stamp.rs`, and optionally `fence.rs` + `unicode*.rs`).

### Build, Lint & Test

Requires Rust `1.83` (`rust-toolchain.toml` pins `1.83.0`):

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

### Credits & Inspiration

Velum, Mnema, and Atlas draw architectural ideas, retrieval/memory/graph concepts, and production design inspiration from **[Uteke](https://github.com/codecoradev/uteke)** (`codecoradev/uteke`) and **[Graphify](https://github.com/Graphify-Labs/graphify)** (`Graphify-Labs/graphify`). Velum, Mnema, and Atlas are clean-room, zero-dependency, pure-`std` Rust implementations under the MIT licence.

### Licence

MIT. See [LICENSE](LICENSE).
