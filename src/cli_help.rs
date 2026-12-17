//! Per-subcommand help text for the `velum` CLI.

pub const USAGE: &str = "\
velum - zero-dependency Rust security and protocol foundation

USAGE:
  velum ready [--json]
  velum redact [--mode redact|strict|off] [--explain] [--json] [FILE|-]
  velum hash [--tombstone] [FILE|-]
  velum core-stamp [DIR] [--json] [--ledger [--release <LABEL>]]
  velum embed-check <DIR> [--json]
  velum ssrf-check [--allow-loopback] [--json] <URL>
  velum --version
  velum help [SUBCOMMAND]

Run `velum <subcommand> --help` for details on one command.
";

pub fn subcommand_help(sub: &str) -> Option<&'static str> {
    match sub {
        "ready" => Some(
            "\
velum ready - report tool readiness

USAGE:
  velum ready [--json]

OPTIONS:
  --json    Print readiness fields as one JSON object.
  -h, --help  Show this help and exit 0.
",
        ),
        "redact" => Some(
            "\
velum redact - scrub secrets from UTF-8 text

USAGE:
  velum redact [--mode redact|strict|off] [--explain] [--json] [FILE|-]

OPTIONS:
  --mode <MODE>  redact (default), strict (also exit 1 if any secret is found), or off.
  --explain      Report each matched rule name and byte offset (start..end) on stderr.
  --json         Print text, rejected flag, and findings (rule, start, end) as JSON.
  -h, --help     Show this help and exit 0.

EXIT CODES:
  0  Clean input, or secrets redacted in redact/off mode.
  1  Strict mode found one or more secrets.
  2  Usage, file read, UTF-8, or scanner error.
",
        ),
        "hash" => Some(
            "\
velum hash - compute a SHA-256 or normalized tombstone digest

USAGE:
  velum hash [--tombstone] [FILE|-]

OPTIONS:
  --tombstone  Strip invisible chars, normalize, case-fold, collapse spaces, then SHA-256.
  -h, --help   Show this help and exit 0.
",
        ),
        "core-stamp" => Some(
            "\
velum core-stamp - print combined and per-file SHA-256 stamps for velum_core

USAGE:
  velum core-stamp [DIR] [--json] [--ledger [--release <LABEL>]]

OPTIONS:
  DIR                Directory of *.rs files to stamp (defaults to compiled-in core).
  --json             Print combined stamp, file count, and per-file hashes as JSON.
  --ledger           Print lines ready to append to conformance/core-stamps.txt.
  --release <LABEL>  Release label for --ledger (defaults to crate version).
  -h, --help         Show this help and exit 0.
",
        ),
        "embed-check" => Some(
            "\
velum embed-check - verify a full or subset embedded velum_core directory

USAGE:
  velum embed-check <DIR> [--json]

Checks every *.rs file in DIR against the per-file hashes in conformance/core-stamps.txt,
verifies every sibling `super::<module>` dependency is present, and prints which release
the copy matches.

OPTIONS:
  --json      Print structured match report as JSON.
  -h, --help  Show this help and exit 0.

EXIT CODES:
  0  Every file and dependency matches a recorded Velum release.
  1  Mismatch, unknown file, or missing sibling dependency.
  2  Usage or directory read error.
",
        ),
        "ssrf-check" => Some(
            "\
velum ssrf-check - validate a URL and check its resolved IP addresses

USAGE:
  velum ssrf-check [--allow-loopback] [--json] <URL>

OPTIONS:
  --allow-loopback  Allow 127.0.0.0/8, ::1, and localhost aliases.
  --json            Print structured result as JSON.
  -h, --help        Show this help and exit 0.

EXIT CODES:
  0  URL syntax is valid and every resolved IP is allowed.
  1  URL or resolved IP is blocked.
  2  Usage error.
",
        ),
        _ => None,
    }
}
