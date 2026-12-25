//! Command-line interface for the `velum` binary.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use crate::cli_help::{subcommand_help, USAGE};
use crate::embed::{check_embedded_dir, compiled_core_stamp, dir_core_stamp, format_ledger_block};
use crate::ready::{ready_json, ready_text};
use crate::velum_core::crypto::sha256_hex;
use crate::velum_core::json::JsonValue;
use crate::velum_core::privacy::{redact, PrivacyMode};
use crate::velum_core::root::is_windows_device_path;
use crate::velum_core::ssrf::validate_and_resolve;
use crate::velum_core::unicode::tombstone_hash;

/// Entry point reading process arguments and stdio.
pub fn run_from_env() -> u8 {
    let args: Vec<String> = env::args().skip(1).collect();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let stderr = io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    run(&args, stdin.lock(), &mut out, &mut err)
}

fn has_help_flag(args: &[String]) -> bool {
    args.iter().any(|a| a == "--help" || a == "-h")
}

/// Testable CLI dispatcher returning a process exit code (`0` = ok).
pub fn run<R: Read, W1: Write, W2: Write>(
    args: &[String],
    stdin: R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let sub = match args.first() {
        Some(s) => s.as_str(),
        None => {
            let _ = write!(stdout, "{USAGE}");
            return 0;
        }
    };

    let rest = &args[1..];
    if let Some(help_text) = subcommand_help(sub) {
        if has_help_flag(rest) {
            let _ = write!(stdout, "{help_text}");
            return 0;
        }
    }

    match sub {
        "ready" => cmd_ready(rest, stdout, stderr),
        "redact" => cmd_redact(rest, stdin, stdout, stderr),
        "hash" => cmd_hash(rest, stdin, stdout, stderr),
        "core-stamp" => cmd_core_stamp(rest, stdout, stderr),
        "embed-check" => cmd_embed_check(rest, stdout, stderr),
        "ssrf-check" => cmd_ssrf_check(rest, stdout, stderr),
        "--version" | "-V" | "version" => {
            let _ = writeln!(stdout, "velum {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "help" | "--help" | "-h" => {
            if let Some(target) = rest.first() {
                if let Some(text) = subcommand_help(target.as_str()) {
                    let _ = write!(stdout, "{text}");
                    return 0;
                }
                let _ = writeln!(stderr, "unknown subcommand: {target}\n");
                let _ = write!(stderr, "{USAGE}");
                return 2;
            }
            let _ = write!(stdout, "{USAGE}");
            0
        }
        other => {
            let _ = writeln!(stderr, "unknown subcommand: {other}\n");
            let _ = write!(stderr, "{USAGE}");
            2
        }
    }
}

fn cmd_ready<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> u8 {
    let mut as_json = false;
    for a in args {
        if a == "--json" {
            as_json = true;
        } else {
            let _ = writeln!(stderr, "unexpected argument for ready: {a}");
            return 2;
        }
    }
    if as_json {
        let _ = writeln!(stdout, "{}", ready_json().to_json_string());
    } else {
        let _ = writeln!(stdout, "{}", ready_text());
    }
    0
}

fn read_input_bytes<R: Read>(path_arg: Option<&str>, mut stdin: R) -> Result<Vec<u8>, String> {
    match path_arg {
        None | Some("-") => {
            let mut buf = Vec::new();
            stdin
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            Ok(buf)
        }
        Some(path) => {
            if is_windows_device_path(path) {
                return Err(format!("refusing Windows device path '{path}'"));
            }
            fs::read(path).map_err(|e| format!("failed to read '{path}': {e}"))
        }
    }
}

fn parse_privacy_mode(s: &str) -> Option<PrivacyMode> {
    match s {
        "redact" => Some(PrivacyMode::Redact),
        "strict" => Some(PrivacyMode::Strict),
        "off" => Some(PrivacyMode::Off),
        _ => None,
    }
}

fn cmd_redact<R: Read, W1: Write, W2: Write>(
    args: &[String],
    stdin: R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let mut mode = PrivacyMode::Redact;
    let mut explain = false;
    let mut as_json = false;
    let mut file: Option<&str> = None;
    let mut i = 0;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--mode" {
            i += 1;
            if i >= args.len() {
                let _ = writeln!(stderr, "--mode requires a value (redact|strict|off)");
                return 2;
            }
            match parse_privacy_mode(args[i].as_str()) {
                Some(m) => mode = m,
                None => {
                    let _ = writeln!(
                        stderr,
                        "invalid --mode '{}'; expected redact|strict|off",
                        args[i]
                    );
                    return 2;
                }
            }
        } else if let Some(val) = arg.strip_prefix("--mode=") {
            match parse_privacy_mode(val) {
                Some(m) => mode = m,
                None => {
                    let _ = writeln!(stderr, "invalid --mode '{val}'; expected redact|strict|off");
                    return 2;
                }
            }
        } else if arg == "--explain" {
            explain = true;
        } else if arg == "--json" {
            as_json = true;
        } else if arg.starts_with('-') && arg != "-" {
            let _ = writeln!(stderr, "unexpected flag for redact: {arg}");
            return 2;
        } else if file.is_none() {
            file = Some(arg);
        } else {
            let _ = writeln!(stderr, "unexpected extra argument for redact: {arg}");
            return 2;
        }
        i += 1;
    }

    let bytes = match read_input_bytes(file, stdin) {
        Ok(b) => b,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            return 2;
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => {
            let src = file.unwrap_or("stdin");
            let _ = writeln!(stderr, "input '{src}' is not valid UTF-8: {e}");
            return 2;
        }
    };

    match redact(&text, mode) {
        Ok(res) => {
            if as_json {
                let findings = res
                    .findings
                    .iter()
                    .map(|f| {
                        JsonValue::object(vec![
                            ("rule", JsonValue::Str(f.rule.clone())),
                            ("start", JsonValue::Int(f.start as i64)),
                            ("end", JsonValue::Int(f.end as i64)),
                        ])
                    })
                    .collect();
                let obj = JsonValue::object(vec![
                    ("text", JsonValue::Str(res.text.clone())),
                    ("rejected", JsonValue::Bool(res.rejected)),
                    ("findings", JsonValue::Array(findings)),
                ]);
                let _ = writeln!(stdout, "{}", obj.to_json_string());
            } else {
                let _ = write!(stdout, "{}", res.text);
            }
            if explain && !as_json {
                if res.findings.is_empty() {
                    let _ = writeln!(stderr, "redact: 0 findings");
                } else {
                    for f in &res.findings {
                        let _ = writeln!(
                            stderr,
                            "redact: rule={} offset={}..{}",
                            f.rule, f.start, f.end
                        );
                    }
                }
            }
            if res.rejected {
                if !as_json {
                    let _ = writeln!(
                        stderr,
                        "strict privacy policy rejected input ({} finding(s))",
                        res.findings.len()
                    );
                }
                1
            } else {
                0
            }
        }
        Err(e) => {
            let _ = writeln!(stderr, "privacy redaction error: {e}");
            2
        }
    }
}

fn cmd_hash<R: Read, W1: Write, W2: Write>(
    args: &[String],
    stdin: R,
    stdout: &mut W1,
    stderr: &mut W2,
) -> u8 {
    let mut tombstone = false;
    let mut file: Option<&str> = None;

    for a in args {
        if a == "--tombstone" {
            tombstone = true;
        } else if a.starts_with('-') && a != "-" {
            let _ = writeln!(stderr, "unexpected flag for hash: {a}");
            return 2;
        } else if file.is_none() {
            file = Some(a.as_str());
        } else {
            let _ = writeln!(stderr, "unexpected extra argument for hash: {a}");
            return 2;
        }
    }

    let bytes = match read_input_bytes(file, stdin) {
        Ok(b) => b,
        Err(msg) => {
            let _ = writeln!(stderr, "{msg}");
            return 2;
        }
    };

    if tombstone {
        match String::from_utf8(bytes) {
            Ok(text) => {
                let _ = writeln!(stdout, "{}", tombstone_hash(&text));
                0
            }
            Err(e) => {
                let src = file.unwrap_or("stdin");
                let _ = writeln!(
                    stderr,
                    "tombstone hash requires valid UTF-8 in '{src}': {e}"
                );
                2
            }
        }
    } else {
        let _ = writeln!(stdout, "{}", sha256_hex(&bytes));
        0
    }
}

fn cmd_core_stamp<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> u8 {
    let mut as_json = false;
    let mut ledger = false;
    let mut release: Option<&str> = None;
    let mut dir: Option<&str> = None;
    let mut i = 0;

    while i < args.len() {
        let a = args[i].as_str();
        if a == "--json" {
            as_json = true;
        } else if a == "--ledger" {
            ledger = true;
        } else if a == "--release" {
            i += 1;
            if i >= args.len() {
                let _ = writeln!(stderr, "--release requires a version label");
                return 2;
            }
            release = Some(args[i].as_str());
        } else if let Some(val) = a.strip_prefix("--release=") {
            if val.is_empty() {
                let _ = writeln!(stderr, "--release requires a non-empty version label");
                return 2;
            }
            release = Some(val);
        } else if a.starts_with('-') {
            let _ = writeln!(stderr, "unexpected flag for core-stamp: {a}");
            return 2;
        } else if dir.is_none() {
            dir = Some(a);
        } else {
            let _ = writeln!(stderr, "unexpected extra argument for core-stamp: {a}");
            return 2;
        }
        i += 1;
    }

    if as_json && ledger {
        let _ = writeln!(stderr, "cannot combine --json and --ledger");
        return 2;
    }

    let stamp = match dir {
        None => compiled_core_stamp(),
        Some(d) => match dir_core_stamp(Path::new(d)) {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(stderr, "failed to compute core-stamp for '{d}': {e}");
                return 2;
            }
        },
    };

    if ledger {
        let label = release.unwrap_or(env!("CARGO_PKG_VERSION"));
        let _ = write!(stdout, "{}", format_ledger_block(label, &stamp));
    } else if as_json {
        let _ = writeln!(stdout, "{}", stamp.to_json().to_json_string());
    } else {
        let _ = writeln!(stdout, "{}", stamp.combined_sha256);
    }
    0
}

fn cmd_embed_check<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> u8 {
    let mut as_json = false;
    let mut dir: Option<&str> = None;

    for a in args {
        if a == "--json" {
            as_json = true;
        } else if a.starts_with('-') {
            let _ = writeln!(stderr, "unexpected flag for embed-check: {a}");
            return 2;
        } else if dir.is_none() {
            dir = Some(a.as_str());
        } else {
            let _ = writeln!(stderr, "unexpected extra argument for embed-check: {a}");
            return 2;
        }
    }

    let target_dir = match dir {
        Some(d) => d,
        None => {
            let _ = writeln!(stderr, "usage: velum embed-check <DIR> [--json]");
            return 2;
        }
    };

    let report = match check_embedded_dir(Path::new(target_dir)) {
        Ok(r) => r,
        Err(e) => {
            let _ = writeln!(stderr, "embed-check failed for '{target_dir}': {e}");
            return 2;
        }
    };

    if as_json {
        let _ = writeln!(stdout, "{}", report.to_json().to_json_string());
    } else if report.matched {
        let rel = report.release.as_deref().unwrap_or("unknown");
        let kind = report.copy_kind.as_deref().unwrap_or("full");
        let _ = writeln!(
            stdout,
            "embed-check: OK (release={rel} kind={kind} files={} stamp={})",
            report.checked_files.len(),
            report.actual_stamp
        );
    } else {
        let _ = writeln!(
            stdout,
            "embed-check: MISMATCH (expected={} actual={})",
            report.expected_stamp, report.actual_stamp
        );
        if !report.modified.is_empty() {
            let _ = writeln!(stdout, "  modified:     {}", report.modified.join(", "));
        }
        if !report.missing_deps.is_empty() {
            let _ = writeln!(stdout, "  missing_deps: {}", report.missing_deps.join(", "));
        }
        if !report.missing.is_empty() {
            let _ = writeln!(stdout, "  missing:      {}", report.missing.join(", "));
        }
        if !report.extra.is_empty() {
            let _ = writeln!(stdout, "  extra:        {}", report.extra.join(", "));
        }
    }

    if report.matched {
        0
    } else {
        1
    }
}

fn cmd_ssrf_check<W1: Write, W2: Write>(args: &[String], stdout: &mut W1, stderr: &mut W2) -> u8 {
    let mut allow_loopback = false;
    let mut as_json = false;
    let mut url: Option<&str> = None;

    for a in args {
        if a == "--allow-loopback" {
            allow_loopback = true;
        } else if a == "--json" {
            as_json = true;
        } else if a.starts_with('-') {
            let _ = writeln!(stderr, "unexpected flag for ssrf-check: {a}");
            return 2;
        } else if url.is_none() {
            url = Some(a.as_str());
        } else {
            let _ = writeln!(stderr, "unexpected extra argument for ssrf-check: {a}");
            return 2;
        }
    }

    let target_url = match url {
        Some(u) => u,
        None => {
            let _ = writeln!(stderr, "usage: velum ssrf-check [--allow-loopback] <URL>");
            return 2;
        }
    };

    match validate_and_resolve(target_url, allow_loopback) {
        Ok(resolved) => {
            if as_json {
                let obj = JsonValue::object(vec![
                    ("allowed", JsonValue::Bool(true)),
                    ("scheme", JsonValue::Str(resolved.scheme.clone())),
                    ("host", JsonValue::Str(resolved.host.clone())),
                    ("port", JsonValue::Int(i64::from(resolved.port))),
                    (
                        "path_and_query",
                        JsonValue::Str(resolved.path_and_query.clone()),
                    ),
                    ("addr", JsonValue::Str(resolved.addr.to_string())),
                    ("curl_resolve", JsonValue::Str(resolved.curl_resolve_arg())),
                ]);
                let _ = writeln!(stdout, "{}", obj.to_json_string());
            } else {
                let _ = writeln!(
                    stdout,
                    "allowed: {}://{}:{}{} -> {}",
                    resolved.scheme,
                    resolved.host,
                    resolved.port,
                    resolved.path_and_query,
                    resolved.addr
                );
            }
            0
        }
        Err(e) => {
            if as_json {
                let obj = JsonValue::object(vec![
                    ("allowed", JsonValue::Bool(false)),
                    ("error", JsonValue::Str(e.message.clone())),
                ]);
                let _ = writeln!(stdout, "{}", obj.to_json_string());
            } else {
                let _ = writeln!(stderr, "blocked: {e}");
            }
            1
        }
    }
}
