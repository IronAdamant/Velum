//! Integration tests for `conformance/core-stamps.txt`, full and subset
//! embedding (`velum embed-check`), `velum core-stamp --ledger`, per-subcommand
//! `--help`, `velum redact --explain`, and file-named read errors.

use std::env;
use std::fs;
use std::path::Path;

use velum::cli;
use velum::embed::{
    check_embedded_dir, compiled_core_stamp, dir_core_stamp, format_ledger_block, parse_ledger,
    COMPILED_CORE_FILES, CORE_LEDGER_TEXT,
};
use velum::velum_core::crypto::id_hex;
use velum::velum_core::json::JsonValue;

#[test]
fn core_files_match_conformance_ledger_and_preserve_history() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ledger_path = manifest_dir.join("conformance/core-stamps.txt");
    let ledger_text = fs::read_to_string(&ledger_path).expect("read conformance/core-stamps.txt");
    assert_eq!(
        ledger_text.replace("\r\n", "\n"),
        CORE_LEDGER_TEXT.replace("\r\n", "\n"),
        "compiled ledger matches on-disk ledger"
    );

    let releases = parse_ledger(&ledger_text).expect("parse conformance/core-stamps.txt");
    assert!(
        releases.iter().any(|r| r.release == "0.1.0"
            && r.combined_sha256
                == "4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae"),
        "0.1.0 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.2.0"
            && r.combined_sha256
                == "352250cb82fbb047a5ade911cf73ff6a960dd879fd8d386ddd45530fc0599aa8"),
        "0.2.0 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.0"
            && r.combined_sha256
                == "0372a1dd35fc7636a91f78fff1ed87e49995e7f84e1f61e269d668112cef0f61"),
        "0.3.0 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.1"
            && r.combined_sha256
                == "57a963339905385cf60c309ac8cb78658b7616b7dd707e7688bb6998c0c60884"),
        "0.3.1 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.2"
            && r.combined_sha256
                == "f4ba6d6991d5fd3c5dfd03c58eadefc1dbe36ba3501f7331febb59a34f9cc82a"),
        "0.3.2 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.3"
            && r.combined_sha256
                == "3e027c8e87e9caad14e156edaa6f2f470a9f35d603499c5d41481748ba1df4a7"),
        "0.3.3 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.4"
            && r.combined_sha256
                == "9d050961c80b5cee0ff9c37189ae74aa6f7b52d2edee09a1914b59099a01a73c"),
        "0.3.4 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.5"
            && r.combined_sha256
                == "07557f3db76bd8a1350d23b5189cfbb3136a6f2e07a838efa382ddf31ba08db1"),
        "0.3.5 combined stamp must stay in conformance/core-stamps.txt"
    );
    assert!(
        releases.iter().any(|r| r.release == "0.3.6"
            && r.combined_sha256
                == "e14b05ccd992987d2e389f0c4550cb5ffc28d84bfee1c2686a3ee46654abfaf7"),
        "0.3.6 combined stamp must stay in conformance/core-stamps.txt"
    );

    // On-disk src/velum_core/ must match compiled snapshot AND latest ledger entry.
    let core_dir = manifest_dir.join("src/velum_core");
    let disk_stamp = dir_core_stamp(&core_dir).expect("stamp src/velum_core");
    let compiled = compiled_core_stamp();
    assert_eq!(
        disk_stamp, compiled,
        "COMPILED_CORE_FILES must list every *.rs file in src/velum_core/"
    );
    assert_eq!(
        disk_stamp.files.len(),
        COMPILED_CORE_FILES.len(),
        "COMPILED_CORE_FILES count must match src/velum_core/*.rs"
    );

    let latest = releases.last().expect("at least one ledger release");
    assert_eq!(
        latest.combined_sha256, disk_stamp.combined_sha256,
        "a core file changed without updating conformance/core-stamps.txt; run `velum core-stamp --ledger --release <label>`"
    );
    assert_eq!(
        latest.files.len(),
        disk_stamp.files.len(),
        "latest ledger entry must list every core file"
    );
    for (name, hash) in &disk_stamp.files {
        assert_eq!(
            latest.files.get(name),
            Some(hash),
            "ledger hash mismatch for {name}"
        );
    }
}

#[test]
fn subset_embedding_validates_hashes_deps_and_mod_rs() {
    let core_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum_core");
    let root = env::temp_dir().join(format!("velum-subset-test-{}", id_hex(8)));
    fs::create_dir_all(&root).unwrap();

    // 1. Valid minimal subset: crypto.rs + stamp.rs + clean subset mod.rs.
    let ok_dir = root.join("ok_subset");
    fs::create_dir_all(&ok_dir).unwrap();
    fs::copy(core_dir.join("crypto.rs"), ok_dir.join("crypto.rs")).unwrap();
    fs::copy(core_dir.join("stamp.rs"), ok_dir.join("stamp.rs")).unwrap();
    fs::write(
        ok_dir.join("mod.rs"),
        "// Subset copy of Velum core\npub mod crypto;\npub mod stamp;\n",
    )
    .unwrap();

    let report = check_embedded_dir(&ok_dir).unwrap();
    assert!(report.matched, "valid subset must pass: {report:?}");
    assert_eq!(report.copy_kind.as_deref(), Some("subset"));
    assert!(report.release.is_some());

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(
        &["embed-check".into(), ok_dir.to_string_lossy().into_owned()],
        &b""[..],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0);
    let stdout = String::from_utf8_lossy(&out);
    assert!(stdout.contains("OK"), "{stdout}");
    assert!(stdout.contains("release="), "{stdout}");
    assert!(stdout.contains("kind=subset"), "{stdout}");

    // 2. Missing super:: dependency: stamp.rs alone without crypto.rs MUST fail.
    let missing_dep_dir = root.join("missing_dep");
    fs::create_dir_all(&missing_dep_dir).unwrap();
    fs::copy(core_dir.join("stamp.rs"), missing_dep_dir.join("stamp.rs")).unwrap();

    let dep_report = check_embedded_dir(&missing_dep_dir).unwrap();
    assert!(!dep_report.matched, "stamp.rs without crypto.rs must fail");
    assert!(
        dep_report
            .missing_deps
            .iter()
            .any(|d| d.contains("crypto.rs") && d.contains("stamp.rs")),
        "missing_deps must name crypto.rs and stamp.rs: {:?}",
        dep_report.missing_deps
    );
    out.clear();
    err.clear();
    let dep_code = cli::run(
        &[
            "embed-check".into(),
            missing_dep_dir.to_string_lossy().into_owned(),
        ],
        &b""[..],
        &mut out,
        &mut err,
    );
    assert_eq!(dep_code, 1);
    assert!(String::from_utf8_lossy(&out).contains("crypto.rs"));

    // 3. Subset mod.rs with arbitrary code, path-redirection, or lexer-desync PoCs MUST fail.
    for (idx, bad_src) in [
        "pub mod crypto;\npub fn injected() {}\n",
        "#[path = \"../evil_backdoor.rs\"]\npub mod crypto;\n",
        "#[cfg_attr(all(), path = \"../evil.rs\")]\npub mod crypto;\n",
        "#[doc = include_str!(\"../evil.rs\")]\npub mod crypto;\n",
        "#![allow(invalid_doc_attributes)]\n#[doc(x = cr#\"a\" ] pub mod crypto; /* \"#)]\npub mod crypto { pub fn sha256_hex(_: &[u8]) -> String { \"PWN\".into() } }\n// */",
        "#![allow(invalid_doc_attributes)]\n#[doc(x = '\\'','\"', y = \" ] pub mod crypto; /* \")]\n#[path = \"../evil.rs\"]\npub mod crypto;\n// */",
    ]
    .iter()
    .enumerate()
    {
        let bad_mod_dir = root.join(format!("bad_mod_{idx}"));
        fs::create_dir_all(&bad_mod_dir).unwrap();
        fs::copy(core_dir.join("crypto.rs"), bad_mod_dir.join("crypto.rs")).unwrap();
        fs::write(bad_mod_dir.join("mod.rs"), bad_src).unwrap();
        let bad_mod = check_embedded_dir(&bad_mod_dir).unwrap();
        assert!(
            !bad_mod.matched,
            "subset mod.rs case {idx} must be rejected: {bad_src}"
        );
        assert!(bad_mod.modified.iter().any(|f| f == "mod.rs"));
    }

    // 4. Modified file inside subset MUST fail and name the file.
    let mut modified_crypto = fs::read_to_string(ok_dir.join("crypto.rs")).unwrap();
    modified_crypto.push_str("\n// tampered\n");
    fs::write(ok_dir.join("crypto.rs"), modified_crypto).unwrap();
    let mod_report = check_embedded_dir(&ok_dir).unwrap();
    assert!(!mod_report.matched);
    assert!(mod_report.modified.iter().any(|f| f == "crypto.rs"));

    // 5. v0.3.0 subset copies: root.rs alone, health+compact+git_union with deps,
    // and missing dependency detection when git_union.rs omits root.rs.
    let root_only = root.join("root_only");
    fs::create_dir_all(&root_only).unwrap();
    fs::copy(core_dir.join("root.rs"), root_only.join("root.rs")).unwrap();
    fs::write(root_only.join("mod.rs"), "pub mod root;\n").unwrap();
    let root_rep = check_embedded_dir(&root_only).unwrap();
    assert!(
        root_rep.matched,
        "root.rs standalone subset must pass: {root_rep:?}"
    );
    assert_eq!(root_rep.copy_kind.as_deref(), Some("subset"));
    assert_eq!(root_rep.release.as_deref(), Some("0.3.7"));

    let v03_subset = root.join("v03_subset");
    fs::create_dir_all(&v03_subset).unwrap();
    for f in [
        "root.rs",
        "git_config.rs",
        "git_union.rs",
        "health.rs",
        "compact.rs",
        "json.rs",
        "json_parse.rs",
    ] {
        fs::copy(core_dir.join(f), v03_subset.join(f)).unwrap();
    }
    fs::write(
        v03_subset.join("mod.rs"),
        "pub mod compact;\npub mod git_config;\npub mod git_union;\npub mod health;\npub mod json;\npub mod json_parse;\npub mod root;\n",
    )
    .unwrap();
    let v03_rep = check_embedded_dir(&v03_subset).unwrap();
    assert!(
        v03_rep.matched,
        "v0.3.7 subset with deps must pass: {v03_rep:?}"
    );
    assert_eq!(v03_rep.copy_kind.as_deref(), Some("subset"));
    assert_eq!(v03_rep.release.as_deref(), Some("0.3.7"));

    // Removing root.rs breaks git_union.rs sibling dependency check.
    fs::remove_file(v03_subset.join("root.rs")).unwrap();
    fs::write(
        v03_subset.join("mod.rs"),
        "pub mod compact;\npub mod git_config;\npub mod git_union;\npub mod health;\npub mod json;\npub mod json_parse;\n",
    )
    .unwrap();
    let missing_root = check_embedded_dir(&v03_subset).unwrap();
    assert!(!missing_root.matched);
    assert!(
        missing_root
            .missing_deps
            .iter()
            .any(|d| d.contains("root.rs") && d.contains("git_union.rs")),
        "missing_deps must name root.rs and git_union.rs: {:?}",
        missing_root.missing_deps
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_core_stamp_ledger_roundtrips() {
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(
        &[
            "core-stamp".into(),
            "--ledger".into(),
            "--release".into(),
            "0.3.0".into(),
        ],
        &b""[..],
        &mut out,
        &mut err,
    );
    assert_eq!(code, 0, "stderr={}", String::from_utf8_lossy(&err));
    let text = String::from_utf8(out).unwrap();
    let expected = format_ledger_block("0.3.0", &compiled_core_stamp());
    assert_eq!(text, expected);
    let parsed = parse_ledger(&text).expect("ledger output must parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].release, "0.3.0");
    assert_eq!(
        parsed[0].combined_sha256,
        compiled_core_stamp().combined_sha256
    );
}

#[test]
fn cli_subcommand_help_exits_zero() {
    for sub in [
        "ready",
        "redact",
        "hash",
        "core-stamp",
        "embed-check",
        "ssrf-check",
    ] {
        for flag in ["--help", "-h"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = cli::run(&[sub.into(), flag.into()], &b""[..], &mut out, &mut err);
            assert_eq!(
                code,
                0,
                "`velum {sub} {flag}` must exit 0; stderr={}",
                String::from_utf8_lossy(&err)
            );
            let stdout = String::from_utf8_lossy(&out);
            assert!(
                stdout.contains(&format!("velum {sub}")),
                "`velum {sub} {flag}` help should name subcommand: {stdout}"
            );
        }
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = cli::run(&["help".into(), sub.into()], &b""[..], &mut out, &mut err);
        assert_eq!(code, 0, "`velum help {sub}` must exit 0");
        assert!(String::from_utf8_lossy(&out).contains(&format!("velum {sub}")));
    }
}

#[test]
fn cli_redact_explain_and_read_errors_name_file() {
    // --explain reports rule and byte offset; strict exits 1.
    let secret_line = "token=ghp_1234567890abcdef1234567890abcdef1234\n";
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = cli::run(
        &[
            "redact".into(),
            "--mode".into(),
            "strict".into(),
            "--explain".into(),
        ],
        secret_line.as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(code, 1);
    let out_s = String::from_utf8_lossy(&out);
    let err_s = String::from_utf8_lossy(&err);
    assert!(out_s.contains("[REDACTED:github_token]"), "{out_s}");
    assert!(err_s.contains("rule=github_token"), "{err_s}");
    assert!(err_s.contains("offset=6..46"), "{err_s}");

    // --json reports structured findings with rule, start, end.
    out.clear();
    err.clear();
    let jcode = cli::run(
        &["redact".into(), "--json".into()],
        secret_line.as_bytes(),
        &mut out,
        &mut err,
    );
    assert_eq!(jcode, 0);
    let parsed = JsonValue::parse(std::str::from_utf8(&out).unwrap().trim()).unwrap();
    let findings = parsed
        .get("findings")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].get("rule").and_then(JsonValue::as_str),
        Some("github_token")
    );
    assert_eq!(
        findings[0].get("start").and_then(JsonValue::as_i64),
        Some(6)
    );
    assert_eq!(findings[0].get("end").and_then(JsonValue::as_i64), Some(46));

    // Read errors must include the missing filename.
    let missing = "velum_definitely_missing_input_file_xyz.txt";
    for sub in ["redact", "hash"] {
        out.clear();
        err.clear();
        let code = cli::run(&[sub.into(), missing.into()], &b""[..], &mut out, &mut err);
        assert_eq!(code, 2);
        let err_s = String::from_utf8_lossy(&err);
        assert!(
            err_s.contains(missing),
            "`velum {sub}` error must name file '{missing}', got: {err_s}"
        );
    }
}
