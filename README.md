# Velum

**The shared safety curtain and protocol engine underneath Mnema, Atlas, and the IronAdamant AI tooling suite.**

When you build several local-first tools for AI coding assistants -- one for long-term memory, one for codebase maps, and others for notes and checks -- they all run into the exact same sharp edges. Every tool needs to scrub accidental passwords and API keys before writing them down, block trick web addresses from reaching private internal networks, unpack Word or PDF files without choking on zip bombs, wrap untrusted text so an AI model cannot be hijacked by hidden instructions, and speak JSON-RPC cleanly without crashing on hostile input.

If each tool re-invents those defences separately, one fix in one repo leaves every other repo vulnerable. If each tool pulls in dozens of third-party packages to do it, you inherit hundreds of transitive dependencies and a fragile supply chain.

Velum solves both problems at once: one audited, zero-dependency Rust core that every tool embeds verbatim and proves untouched with a cryptographic stamp.

## Why It Matters (Plain English)

Think of Velum like a **standardised fireproof curtain and inspection kit** shared across every workshop on the same floor:

- **Scrubs secrets automatically, without stalling:** Before text is indexed or saved, Velum catches 30 classes of leaked credentials (private keys, cloud keys, GitHub/Stripe/OpenAI/Anthropic tokens, URL passwords, high-entropy assignments) in linear time. Attackers cannot freeze it with pathological strings or smuggle tokens past it using invisible Unicode characters.
- **Stops prompt-injection breakouts:** Whenever an AI assistant reads stored notes or repository files, Velum wraps them in protective `<stored-data>` or `<untrusted_source>` fences and neutralises any sneaky closing tags hidden inside the content -- even tags split across newlines or zero-width spaces.
- **Blocks sneaky network requests (SSRF):** When an optional feature calls an HTTP endpoint, Velum checks the hostname, blocks private, link-local, metadata, and NAT64-wrapped addresses, resolves DNS once, and pins the connection to that exact IP so DNS rebinding cannot redirect it.
- **Reads office documents and PDFs safely:** Built-in DEFLATE, ZIP, XML, DOCX, XLSX, and PDF extractors refuse zip bombs (hard ceilings on raw size, uncompressed size, and 200x expansion ratio), refuse `../` archive path traversal, and never expand XML external entities (XXE).
- **Verifies every downstream copy:** Tools like Mnema and Atlas copy Velum's core directory verbatim rather than pulling external packages. Running `velum embed-check` checks a single SHA-256 stamp to prove the copy has not drifted or been silently tampered with.

### Everyday Examples

- **Scrubbing a log or transcript before sharing:** Pipe any file through `velum redact` to replace leaked keys with `[REDACTED:<rule>]`, or use `--mode strict` in a pre-commit check so any leaked credential exits with status `1`.
- **Testing whether an integration URL is safe:** Run `velum ssrf-check https://api.example.com/v1` to verify a URL resolves strictly to a public IP, or pass `--allow-loopback` when checking a local Ollama endpoint.
- **Checking a sibling repo's embedded security core:** Run `velum embed-check ../Mnema/src/velum` in CI to confirm Mnema carries the exact hardened Velum core release.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) first for the single-file module map, core invariants, CLI contract, and exact build/lint/test commands.

### Overview & Guarantees

Velum (`v0.1.0`) is the zero-dependency, pure-`std` Rust security, parsing, compression, networking, and MCP protocol foundation shared by Mnema, Atlas, and the wider IronAdamant / Mem-Harness suite.

- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`velum`).
- **Memory-safe & portable:** `#![forbid(unsafe_code)]` across every crate root; compiles cleanly on Rust `1.83` (`edition = "2021"`) on Linux, macOS, and Windows. MIT licence.
- **Self-contained embeddable core:** `src/velum_core/` (12 files: `mod.rs` + 11 modules) imports strictly `std` and sibling `super::*` modules -- zero `crate::` references -- so sibling pure-`std` repos (`Mnema/src/velum/`, `Atlas/src/velum/`) copy the directory verbatim and verify integrity against `conformance/core-stamps.txt` (current `v0.1.0` stamp: `4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae`).
- **Stateless CLI:** `velum` never creates hidden stores, lockfiles, or background state.

### Architecture & `velum_core/` Modules

| Module | Responsibilities & Key Guarantees |
| --- | --- |
| `crypto.rs` | FIPS 180-4 SHA-256 and SHA-1, Castagnoli CRC32C (`0x82F63B78`), constant-time equality (`ct_eq`), OS-backed randomness (`random_bytes`, `random_hex`), RFC 9562 UUIDv7, lowercase hex codec. |
| `unicode.rs` | Exact 23-range invisible/zero-width/format/bidi/tag/variation-selector/control predicate (`is_invisible`, `strip_invisible`), pure-`std` NFKC normalisation, 6-iteration fixpoint casefolding (Turkish `I`+dot, German eszett, Greek final sigma, ligatures), `tombstone_hash`, Shannon entropy. |
| `json.rs` | Strict RFC 8259 JSON parser and serialiser with order-preserving objects (`Vec<(String, JsonValue)>`), `NaN`/`Infinity` rejection, `MAX_NESTING_DEPTH = 128`, UTF-16 surrogate pair decoding, trailing-data rejection. |
| `toml.rs` | Pure-`std` TOML 1.0 parser, deep-merge, dotted-path lookup, and `strip_untrusted_project_keys` enforcing the 16-key `UNTRUSTED_PROJECT_KEYS` security denylist. |
| `deflate.rs` | RFC 1951 DEFLATE and RFC 1950 zlib inflate, ZIP reader/writer, XXE-impossible XML text extractor, and DOCX/XLSX/PDF extractors with fail-closed zip-bomb limits (`MAX_ZIP_RAW_BYTES = 50 MiB`, `MAX_ZIP_UNCOMPRESSED_BYTES = 512 MiB`, `MAX_ZIP_RATIO = 200`) and path-traversal refusal. |
| `privacy.rs` | ReDoS-proof 3-pass linear-time DFA (`PrivacyMode::Redact`, `Strict`, `Off`) covering 30 exact rules across invisible-stripped projection views, PEM blocks, whole-secret prefixes, entropy-gated context assignments, and `#1794` anti-bypass guards with guaranteed idempotency (`redact(redact(x)) == redact(x)`). |
| `fence.rs` | Prompt-injection fencing (`fence_stored_data`, `fence_untrusted_source`) stripping invisible characters in tags, neutralising `stored-data` variants, sanitising tag attributes, and defanging whitespace/newline-split `<untrusted_source>`, `<system>`, and `<instructions>` sentinels. |
| `http.rs` | Pure-`std` HTTP/1.1 parser, response writer, RFC 9112 duplicate-`Host` rejection, loopback `HostGuard`, per-request CSP nonce generator, dual-level Admin / Read-Only SHA-256 Bearer auth, and bounded-thread `HttpServer` with `catch_unwind` isolation. |
| `ssrf.rs` | URL validation, IPv4/IPv6 CIDR blocking (RFC 1918, CGNAT, link-local, metadata `169.254.169.254`, ULA, IPv4-mapped `::ffff:*`, RFC 6052/8215 NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4), metadata hostname blocking, and single-resolution DNS pinning (`ResolvedTarget::curl_resolve_arg`). |
| `mcp.rs` | Newline-delimited JSON-RPC 2.0 stdio MCP server engine (`serve_stdio`, `serve_io`, `handle_jsonrpc_line`) supporting protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`; `MAX_LINE_BYTES = 4 MiB`, `Access::ReadOnly` filtering & denial, automatic `<stored-data>` fencing, and `catch_unwind` panic isolation. |
| `os_tools.rs` | Honest 5-state `ToolLedgerState` (`Pass`, `Fail`, `NotInstalled`, `UnsupportedEnv`, `NotRun`), `probe_binary`, bounded-deadline subprocess runner (`run_with_deadline`) with cleared environment, and stdin-only `curl -K -` HTTP transport pinned via `--resolve`, RFC 9110 `tchar` header validation, and `0o600` temp-file protection against `@file` body exfiltration. |

### CLI Quickstart

```sh
# Mem-Harness readiness probe
velum ready --json

# Redact secrets from stdin or a file (--mode redact|strict|off)
printf 'token = "ghp_1234567890abcdefghijklmnopqrstuvwx"\n' | velum redact
velum redact --mode strict notes.md

# Compute raw SHA-256 or NFKC-normalised tombstone SHA-256
velum hash README.md
printf 'Legacy Secret Value' | velum hash --tombstone

# Print compiled-in core stamp or hash a target directory
velum core-stamp --json
velum core-stamp src/velum_core

# Verify an embedded copy inside Mnema or Atlas
velum embed-check ../Mnema/src/velum --json
velum embed-check ../Atlas/src/velum

# Validate a URL against SSRF policy and inspect resolved IP pinning
velum ssrf-check https://example.com --json
velum ssrf-check --allow-loopback http://127.0.0.1:11434/api/embeddings
```

Exit codes: `0` = ok / matched / allowed, `1` = strict privacy rejection / embed-check mismatch / SSRF blocked, `2` = CLI usage, UTF-8, or I/O error.

### Embedding in Sibling Crates

Velum follows the same verbatim-copy embedding discipline as Sigillum. Consumer crates copy `src/velum_core/` unchanged into `src/velum/`, lock the expected combined SHA-256 stamp in `tests/velum_copy.rs`, and verify freshness with `velum embed-check`. See [docs/EMBEDDING.md](docs/EMBEDDING.md) and [SPEC.md](SPEC.md) for the exact stamping algorithm and cross-platform CRLF normalisation rules.

### Inside IronAdamant / Mem-Harness

Velum is the **shared zero-dependency core foundation** -- it does not replace any existing Mem-Harness tool:

- **Sigillum** remains the sole owner of canonical `sha256-c1` content stamps, manifests, and detached OpenSSH signature verification (`verify-sig`). Velum does not implement `sha256-c1` manifests or SSH verification.
- **Mnema** embeds `src/velum_core/` as `src/velum/` for privacy redaction, Unicode tombstones, TOML/JSON codecs, HTTP/MCP serving, and safe OS-tool calls.
- **Atlas** embeds `src/velum_core/` as `src/velum/` for DOCX/XLSX/PDF DEFLATE extraction, privacy redaction, prompt fencing, SSRF-pinned semantic LLM calls, HTTP/MCP serving, and 5-state `tool_ledger` reporting.

### Build, Lint & Test

Requires Rust `1.83` (`rust-toolchain.toml` pins `1.83.0`):

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Verified `v0.1.0` baseline: `68/68` tests passing (`52` unit + `5` adversarial real-corpus + `6` net/MCP + `2` privacy [230 parity vectors + ReDoS] + `3` zero-dependency checks), `0` clippy warnings, `Cargo.lock == 1` package.

### Credits & Inspiration

Velum, Mnema, and Atlas draw architectural ideas, retrieval/memory/graph concepts, and production design inspiration from **[Uteke](https://github.com/codecoradev/uteke)** (`codecoradev/uteke`) and **[Graphify](https://github.com/Graphify-Labs/graphify)** (`Graphify-Labs/graphify`). Velum, Mnema, and Atlas are clean-room, zero-dependency, pure-`std` Rust implementations under the MIT licence.

### Licence

MIT. See [LICENSE](LICENSE).
