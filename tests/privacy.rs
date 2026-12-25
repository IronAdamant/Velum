//! Privacy scanner, prompt-injection fencing, test vector suite, and stress smoke tests.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use velum::velum_core::fence::{fence_stored_data, fence_untrusted_source};
use velum::velum_core::json::JsonValue;
use velum::velum_core::privacy::{redact, sanitize_label, PrivacyMode};
use velum::velum_core::unicode::{is_invisible, strip_invisible};

fn load_vectors() -> Vec<JsonValue> {
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    path.push("tests");
    path.push("privacy-vectors.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let root = JsonValue::parse(&raw).expect("privacy-vectors.json must be valid RFC 8259 JSON");
    assert_eq!(
        root.get("schema_version").and_then(JsonValue::as_i64),
        Some(1),
        "unexpected schema_version"
    );
    let arr = root
        .get("vectors")
        .and_then(JsonValue::as_array)
        .expect("vectors must be a JSON array");
    if let Some(declared) = root.get("count").and_then(JsonValue::as_i64) {
        assert_eq!(
            declared as usize,
            arr.len(),
            "privacy-vectors.json count field does not match vectors.len()"
        );
    }
    arr.to_vec()
}

fn read_str_or_parts(v: &JsonValue, id: &str, key: &str, parts_key: &str) -> String {
    if let Some(s) = v.get(key).and_then(JsonValue::as_str) {
        return s.to_string();
    }
    if let Some(arr) = v.get(parts_key).and_then(JsonValue::as_array) {
        let mut out = String::new();
        for item in arr {
            out.push_str(
                item.as_str()
                    .unwrap_or_else(|| panic!("vector {id}: {parts_key} entry must be string")),
            );
        }
        return out;
    }
    panic!("vector {id} missing {key}/{parts_key}");
}

fn parse_mode(s: &str) -> PrivacyMode {
    match s {
        "redact" => PrivacyMode::Redact,
        "strict" => PrivacyMode::Strict,
        "off" => PrivacyMode::Off,
        other => panic!("unknown privacy mode in vector: {other}"),
    }
}

#[test]
fn privacy_vectors_all_pass() {
    let vectors = load_vectors();
    assert!(
        vectors.len() >= 200,
        "expected at least 200 privacy vectors, found {}",
        vectors.len()
    );

    let mut seen_ids = HashSet::new();
    let mut seen_rules = HashSet::new();

    for v in &vectors {
        let id = v
            .get("id")
            .and_then(JsonValue::as_str)
            .expect("vector missing id");
        assert!(seen_ids.insert(id.to_string()), "duplicate vector id: {id}");

        let kind = v
            .get("kind")
            .and_then(JsonValue::as_str)
            .unwrap_or_else(|| panic!("vector {id} missing kind"));

        match kind {
            "redact" => {
                let mode_str = v
                    .get("mode")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("vector {id} missing mode"));
                let mode = parse_mode(mode_str);
                let input_owned = read_str_or_parts(v, id, "input", "input_parts");
                let input = input_owned.as_str();
                let expected_text_owned =
                    read_str_or_parts(v, id, "expected_text", "expected_text_parts");
                let expected_text = expected_text_owned.as_str();
                let expected_rejected = v
                    .get("expected_rejected")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or_else(|| panic!("vector {id} missing expected_rejected"));
                let expected_rules: Vec<&str> = v
                    .get("expected_rules")
                    .and_then(JsonValue::as_array)
                    .unwrap_or_else(|| panic!("vector {id} missing expected_rules"))
                    .iter()
                    .map(|r| r.as_str().expect("rule must be string"))
                    .collect();

                let res = redact(input, mode)
                    .unwrap_or_else(|e| panic!("vector {id} returned unexpected error: {e}"));

                let actual_rules: Vec<&str> =
                    res.findings.iter().map(|f| f.rule.as_str()).collect();
                assert_eq!(
                    actual_rules, expected_rules,
                    "vector {id}: rules mismatch\ninput: {input:?}\nactual_text: {:?}",
                    res.text
                );
                assert_eq!(
                    res.text, expected_text,
                    "vector {id}: redacted text mismatch\ninput: {input:?}"
                );
                assert_eq!(
                    res.rejected, expected_rejected,
                    "vector {id}: rejected mismatch"
                );

                // Verify finding offsets are valid UTF-8 char boundaries, sorted, and non-overlapping.
                let mut prev_end = 0usize;
                for f in &res.findings {
                    assert!(
                        f.start < f.end && f.end <= input.len(),
                        "vector {id}: invalid span {}..{} for len {}",
                        f.start,
                        f.end,
                        input.len()
                    );
                    assert!(
                        input.is_char_boundary(f.start) && input.is_char_boundary(f.end),
                        "vector {id}: span {}..{} not on UTF-8 char boundaries",
                        f.start,
                        f.end
                    );
                    assert!(
                        f.start >= prev_end,
                        "vector {id}: overlapping or unsorted spans (prev_end={prev_end}, start={})",
                        f.start
                    );
                    prev_end = f.end;
                    seen_rules.insert(f.rule.clone());
                }

                // Verify idempotency on every Redact/Strict output.
                if mode != PrivacyMode::Off {
                    let second = redact(&res.text, PrivacyMode::Redact)
                        .unwrap_or_else(|e| panic!("vector {id}: second pass failed: {e}"));
                    assert!(
                        second.findings.is_empty(),
                        "vector {id}: redaction is not idempotent!\nfirst:  {:?}\nsecond: {:?}\nfindings: {:?}",
                        res.text,
                        second.text,
                        second.findings
                    );
                    assert_eq!(
                        second.text, res.text,
                        "vector {id}: second pass altered output text"
                    );
                }
            }
            "fence_stored_data" => {
                let input = v
                    .get("input")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("vector {id} missing input"));
                let fenced = fence_stored_data(input);
                assert!(
                    fenced.starts_with("<stored-data>\n"),
                    "vector {id}: missing opening <stored-data> tag"
                );
                assert!(
                    fenced.ends_with("\n</stored-data>"),
                    "vector {id}: missing closing </stored-data> tag"
                );
                let inner =
                    &fenced["<stored-data>\n".len()..fenced.len() - "\n</stored-data>".len()];

                if let Some(expected_inner) = v.get("expected_inner").and_then(JsonValue::as_str) {
                    assert_eq!(inner, expected_inner, "vector {id}: inner mismatch");
                }
                for needle in v
                    .get("must_contain")
                    .and_then(JsonValue::as_array)
                    .unwrap_or_else(|| panic!("vector {id} missing must_contain"))
                {
                    let n = needle.as_str().expect("must_contain item must be string");
                    assert!(
                        inner.contains(n),
                        "vector {id}: inner missing expected {n:?}\ninner: {inner:?}"
                    );
                }
                let stripped_lower = strip_invisible(inner).to_ascii_lowercase();
                for forbidden in v
                    .get("must_not_contain_inner_ci")
                    .and_then(JsonValue::as_array)
                    .unwrap_or_else(|| panic!("vector {id} missing must_not_contain_inner_ci"))
                {
                    let f = forbidden
                        .as_str()
                        .expect("must_not_contain_inner_ci item must be string");
                    assert!(
                        !stripped_lower.contains(&f.to_ascii_lowercase()),
                        "vector {id}: breakout token {f:?} survived in inner: {inner:?}"
                    );
                }
            }
            "fence_untrusted_source" => {
                let path = v
                    .get("path")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("vector {id} missing path"));
                let sha256 = v
                    .get("sha256")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("vector {id} missing sha256"));
                let input = v
                    .get("input")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("vector {id} missing input"));
                let expected_open = v
                    .get("expected_opening_tag")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("vector {id} missing expected_opening_tag"));

                let fenced = fence_untrusted_source(path, sha256, input);
                let open_prefix = format!("{expected_open}\n");
                assert!(
                    fenced.starts_with(&open_prefix),
                    "vector {id}: opening tag mismatch\nexpected prefix: {open_prefix:?}\nactual: {:?}",
                    fenced.lines().next()
                );
                assert!(
                    fenced.ends_with("\n</untrusted_source>"),
                    "vector {id}: missing closing </untrusted_source> tag"
                );
                let inner =
                    &fenced[open_prefix.len()..fenced.len() - "\n</untrusted_source>".len()];

                for needle in v
                    .get("must_contain")
                    .and_then(JsonValue::as_array)
                    .unwrap_or_else(|| panic!("vector {id} missing must_contain"))
                {
                    let n = needle.as_str().expect("must_contain item must be string");
                    assert!(
                        inner.contains(n),
                        "vector {id}: inner missing expected {n:?}\ninner: {inner:?}"
                    );
                }
                for forbidden in v
                    .get("must_not_contain_inner")
                    .and_then(JsonValue::as_array)
                    .unwrap_or_else(|| panic!("vector {id} missing must_not_contain_inner"))
                {
                    let f = forbidden
                        .as_str()
                        .expect("must_not_contain_inner item must be string");
                    assert!(
                        !inner.contains(f),
                        "vector {id}: raw sentinel {f:?} survived in inner: {inner:?}"
                    );
                }
            }
            "sanitize_label" => {
                let input_owned = read_str_or_parts(v, id, "input", "input_parts");
                let input = input_owned.as_str();
                let expected_text_owned =
                    read_str_or_parts(v, id, "expected_text", "expected_text_parts");
                let expected_text = expected_text_owned.as_str();
                let actual = sanitize_label(input);
                assert_eq!(
                    actual, expected_text,
                    "vector {id}: sanitize_label mismatch"
                );
                assert!(actual.chars().count() <= 256);
                assert!(
                    !actual.chars().any(|c| c.is_control() || is_invisible(c)),
                    "vector {id}: control or invisible char survived"
                );
            }
            other => panic!("vector {id}: unsupported kind {other}"),
        }
    }

    // Ensure every single privacy rule is covered by at least one positive vector.
    let required_rules = [
        "pem_private_key",
        "aws_access_key",
        "github_token",
        "gitlab_pat",
        "slack_token",
        "stripe_key",
        "openai_key",
        "anthropic_key",
        "google_api_key",
        "huggingface_token",
        "npm_token",
        "pypi_token",
        "twilio_key",
        "sendgrid_key",
        "jwt",
        "url_credentials",
        "discord_webhook",
        "discord_bot_token",
        "slack_webhook",
        "shopify_token",
        "linear_api_key",
        "supabase_secret",
        "bearer_token",
        "telegram_bot_token",
        "azure_storage_key",
        "hashicorp_vault_token",
        "context_password",
        "context_token",
        "context_secret",
        "context_key",
    ];
    for rule in required_rules {
        assert!(
            seen_rules.contains(rule),
            "required rule {rule:?} was not exercised by privacy-vectors.json"
        );
    }
}

#[test]
fn redos_linear_time_100kib_stress_suite() {
    // Exact linear-time complexity is enforced by the work-counted unit test inside
    // `velum_core::privacy`; this integration test provides a generous wall-clock smoke check.
    let target_bytes = 100 * 1024;
    let budget = Duration::from_secs(2);

    let repeat_to = |chunk: &str| -> String {
        let count = (target_bytes / chunk.len()) + 1;
        chunk.repeat(count)
    };

    let cases: Vec<(&str, String)> = vec![
        (
            "pem_unclosed_markers",
            repeat_to(&["-----BEGIN RSA ", "PRIVATE KEY-----\n"].concat()),
        ),
        (
            "pem_header_near_miss",
            repeat_to("-----BEGIN AAAAAAAAAAAAAAAAAAAA"),
        ),
        (
            "jwt_near_miss",
            repeat_to("eyJaaaaaaaaaaa.eyJaaaaaaaaaaa.a "),
        ),
        ("azure_accountkey_repeats", repeat_to("AccountKey=")),
        ("sendgrid_near_miss", repeat_to("SG.SG.SG.SG.")),
        (
            "url_scheme_repeats",
            repeat_to("https://https://postgres://user:pass "),
        ),
        ("openai_sk_repeats", repeat_to("sk-sk-sk-proj-sk-ant-")),
        (
            "pass3_unclosed_quotes_multiline",
            repeat_to("password = \"unclosed_value\n"),
        ),
        (
            "pass3_unclosed_quotes_singleline",
            repeat_to("password = \"unclosed_value "),
        ),
        ("pass3_pwd_eq_chain", repeat_to("pwd=aaaaaaa=")),
        ("pass3_pwd_colon_chain", repeat_to("pwd:aaaaaaa:")),
        ("pass3_key_assignments", repeat_to("api_key = xxxxxxxxxx; ")),
        ("telegram_digits", repeat_to("1234567890")),
    ];

    for (name, payload) in &cases {
        assert!(payload.len() >= target_bytes);
        let start = Instant::now();
        let res = redact(payload, PrivacyMode::Redact)
            .unwrap_or_else(|e| panic!("stress case {name} failed: {e}"));
        let elapsed = start.elapsed();
        assert!(
            elapsed < budget,
            "ReDoS regression in {name}: {} bytes took {:?} (budget {:?})",
            payload.len(),
            elapsed,
            budget
        );
        // Touch result so the compiler cannot optimize it away.
        assert!(!res.text.is_empty());
    }

    // Also stress-test both prompt fencing primitives on 100 KiB pathological inputs.
    let fence_sd_payload = repeat_to("</stored\u{200B}-dat ");
    let start = Instant::now();
    let fenced_sd = fence_stored_data(&fence_sd_payload);
    let elapsed_sd = start.elapsed();
    assert!(
        elapsed_sd < budget,
        "fence_stored_data 100 KiB took {:?} (budget {:?})",
        elapsed_sd,
        budget
    );
    assert!(fenced_sd.starts_with("<stored-data>\n"));

    let fence_us_payload = repeat_to("<sys\u{200B}te <untrusted_sourc ");
    let start = Instant::now();
    let fenced_us = fence_untrusted_source("stress.txt", "0000", &fence_us_payload);
    let elapsed_us = start.elapsed();
    assert!(
        elapsed_us < budget,
        "fence_untrusted_source 100 KiB took {:?} (budget {:?})",
        elapsed_us,
        budget
    );
    assert!(fenced_us.starts_with("<untrusted_source "));
}

#[test]
fn chained_inner_keys_and_special_url_passwords_are_redacted() {
    // Finding 3: camelCase and digit-bearing inner keys in chained assignments must
    // redact the RHS secret, never the key name.
    let chained = [
        (
            "secret: awsSecretAccessKey=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "awsSecretAccessKey=",
        ),
        (
            "password: dbPassword=Tr0ub4dor&3!",
            "Tr0ub4dor&3!",
            "dbPassword=",
        ),
        (
            "secret: prod_key_2026=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "prod_key_2026=",
        ),
        (
            "token: auth_token_2=xK9mP2vQ8nL4wR7t9aB",
            "xK9mP2vQ8nL4wR7t9aB",
            "auth_token_2=",
        ),
        (
            "secret: awsSecretAccessKey=\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "awsSecretAccessKey=",
        ),
        (
            "secret: dbPassword=\"Tr0ub4dor&3!\"",
            "Tr0ub4dor&3!",
            "dbPassword=",
        ),
        (
            "password: prod_key_2026: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "prod_key_2026:",
        ),
        (
            "secret: customField: Tr0ub4dor&3!",
            "Tr0ub4dor&3!",
            "customField:",
        ),
        ("secret: custom=\"Tr0ub4dor&3!\"", "Tr0ub4dor&3!", "custom="),
        (
            "secret: custom_field: Tr0ub4dor&3!",
            "Tr0ub4dor&3!",
            "custom_field:",
        ),
        ("secret: custom = Tr0ub4dor&3!", "Tr0ub4dor&3!", "custom ="),
    ];
    for (input, secret, kept_key) in chained {
        let res = redact(input, PrivacyMode::Strict).expect("redact");
        assert!(res.rejected, "strict mode must reject: {input}");
        assert!(
            !res.text.contains(secret),
            "secret leaked in {:?} -> {:?}",
            input,
            res.text
        );
        assert!(
            res.text.contains(kept_key),
            "inner key should stay visible in {:?} -> {:?}",
            input,
            res.text
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("second pass");
        assert_eq!(second.text, res.text, "must be idempotent for {input}");
    }

    // Finding 4: URL passwords starting with `$` or `<` or containing JSON escapes `\\` / `\"`.
    let urls = [
        (
            "https://admin:$up3rS3cr3tPass!@db.example.invalid/app",
            "$up3rS3cr3tPass!",
        ),
        (
            "postgres://admin:$ecretDbPass99!@db.example.invalid/prod",
            "$ecretDbPass99!",
        ),
        (
            "https://admin:<MyS3cr3tPass!@db.example.invalid/app",
            "<MyS3cr3tPass!",
        ),
        (
            r#"{"url":"https://admin:My\\S3cr3tPass!@db.example.invalid/app"}"#,
            r#"My\\S3cr3tPass!"#,
        ),
        (
            r#"{"url":"https://admin:My\"S3cr3tPass!@db.example.invalid/app"}"#,
            r#"My\"S3cr3tPass!"#,
        ),
        (
            r#"{"url":"https://admin:My\/S3cr3tPass!@db.example.invalid/app"}"#,
            r#"My\/S3cr3tPass!"#,
        ),
        ("https://admin:<abc>def@db.example.invalid/app", "<abc>def"),
        (
            "https://admin:My>S3cr3tPass!@db.example.invalid/app",
            "My>S3cr3tPass!",
        ),
        (
            "https://admin:<Tr0ub4dor&3!>@db.example.invalid/app",
            "<Tr0ub4dor&3!>",
        ),
        (
            "https://admin:My{S3cr3t}Pass@db.example.invalid/app",
            "My{S3cr3t}Pass",
        ),
        (
            "https://admin:p@ss<word@host.example.invalid/app",
            "ss<word",
        ),
    ];
    for (input, secret) in urls {
        let res = redact(input, PrivacyMode::Strict).expect("redact");
        assert!(res.rejected, "strict mode must reject URL: {input}");
        assert!(
            !res.text.contains(secret),
            "URL password leaked in {:?} -> {:?}",
            input,
            res.text
        );
        assert!(
            res.text.contains("[REDACTED:url_credentials]"),
            "expected url_credentials redaction in {:?}",
            res.text
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("second pass");
        assert_eq!(second.text, res.text, "must be idempotent for {input}");
    }

    // Genuine URL template placeholders remain unredacted.
    for safe_url in [
        "https://user:$DB_PASSWORD@db.example.invalid/app",
        "https://user:${DB_PASS}@db.example.invalid/app",
        "https://user:<password>@db.example.invalid/app",
    ] {
        let res = redact(safe_url, PrivacyMode::Strict).expect("redact");
        assert!(!res.rejected, "placeholder URL must stay clean: {safe_url}");
        assert_eq!(res.text, safe_url);
    }

    // Pass 3 regressions: single-`=` and double-`==` unquoted base64 secrets before
    // punctuation/HTML/query/JSON closing quotes must redact without leaking, and
    // multi-hop chained assignments must preserve inner keys while redacting the secret.
    let b64_cases = [
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=.",
            "secret=[REDACTED:context_secret].",
        ),
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo==.",
            "secret=[REDACTED:context_secret].",
        ),
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=&other=1",
            "secret=[REDACTED:context_secret]&other=1",
        ),
        (
            "<span>secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=</span>",
            "<span>secret=[REDACTED:context_secret]</span>",
        ),
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=!",
            "secret=[REDACTED:context_secret]!",
        ),
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=?",
            "secret=[REDACTED:context_secret]?",
        ),
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=|end",
            "secret=[REDACTED:context_secret]|end",
        ),
        (
            "secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=/end",
            "secret=[REDACTED:context_secret]/end",
        ),
        (
            r#"{"msg":"secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="}"#,
            r#"{"msg":"secret=[REDACTED:context_secret]"}"#,
        ),
        (
            r#"{"msg":"secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=","ok":true}"#,
            r#"{"msg":"secret=[REDACTED:context_secret]","ok":true}"#,
        ),
        (
            r#"\"secret=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=\""#,
            r#"\"secret=[REDACTED:context_secret]\""#,
        ),
    ];
    for (input, expected) in b64_cases {
        let res = redact(input, PrivacyMode::Strict).expect("redact");
        assert!(
            res.rejected,
            "strict mode must reject base64 secret: {input}"
        );
        assert_eq!(
            res.text, expected,
            "unexpected base64 redaction for {input}"
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("second pass");
        assert_eq!(second.text, res.text, "must be idempotent for {input}");
    }

    let triple_chained = [
        (
            "secret: wrapper: awsSecretAccessKey=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "awsSecretAccessKey",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
        (
            r#"secret: a: b: c = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY""#,
            "c =",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
    ];
    for (input, kept, secret) in triple_chained {
        let res = redact(input, PrivacyMode::Strict).expect("redact");
        assert!(
            res.rejected,
            "strict mode must reject triple chain: {input}"
        );
        assert!(res.text.contains(kept), "kept {kept:?} in {:?}", res.text);
        assert!(
            !res.text.contains(secret),
            "leaked {secret:?} in {:?}",
            res.text
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("second pass");
        assert_eq!(second.text, res.text, "must be idempotent for {input}");
    }

    // Pass 3 regressions: URL credentials followed by HTML/braces/escaped JSON paths and
    // trailing `@` must never fail open or over-redact adjacent HTML/email text.
    let url_boundary_cases = [
        (
            "<p>https://admin:MyS3cr3tPass!@db.example<br>email:@<end>",
            "<p>https://[REDACTED:url_credentials]@db.example<br>email:@<end>",
        ),
        (
            "https://admin:MyS3cr3tPass!@db.example>foo@",
            "https://[REDACTED:url_credentials]@db.example>foo@",
        ),
        (
            "{url:https://admin:MyS3cr3tPass!@db.example}{x:@}",
            "{url:https://[REDACTED:url_credentials]@db.example}{x:@}",
        ),
        (
            r#"{"url":"https://admin:MyS3cr3tPass!@db.example\/users\/@"}"#,
            r#"{"url":"https://[REDACTED:url_credentials]@db.example\/users\/@"}"#,
        ),
        (
            "<p>https://admin:MyS3cr3tPass!@db.example<br>alice@corp.com</p>",
            "<p>https://[REDACTED:url_credentials]@db.example<br>alice@corp.com</p>",
        ),
        (
            "<p>https://admin:MyS3cr3tPass!@db<br>alice@corp.com</p>",
            "<p>https://[REDACTED:url_credentials]@db<br>alice@corp.com</p>",
        ),
        (
            "https://admin:MyS3cr3tPass!@db.example@",
            "https://[REDACTED:url_credentials]@db.example@",
        ),
    ];
    for (input, expected) in url_boundary_cases {
        let res = redact(input, PrivacyMode::Strict).expect("redact");
        assert!(res.rejected, "strict mode must reject URL: {input}");
        assert_eq!(res.text, expected, "unexpected URL redaction for {input}");
        let second = redact(&res.text, PrivacyMode::Redact).expect("second pass");
        assert_eq!(second.text, res.text, "must be idempotent for {input}");
    }
}

#[test]
fn pass1_qa_regressions_vl1_vl2_vl3_vl5() {
    // VL1: Unclosed PEM private key in single-line JSON must redact header + entire base64 body.
    let vl1_cases = [
        (
            r#"{"log":"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\nMIIEpAIBAAKCAQEA9876543210fedcba"}"#,
            r#"{"log":"[REDACTED:pem_private_key]"}"#,
        ),
        (
            r#"["-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1111","-----BEGIN EC PRIVATE KEY-----\nMIIEpAIBAAKCAQEA2222"]"#,
            r#"["[REDACTED:pem_private_key]","[REDACTED:pem_private_key]"]"#,
        ),
        (
            "\"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\nMIIEpAIBAAKCAQEA9876543210fedcba\"",
            "\"[REDACTED:pem_private_key]\"",
        ),
    ];
    for (input, expected) in vl1_cases {
        let res = redact(input, PrivacyMode::Redact).expect("redact vl1");
        assert_eq!(res.text, expected, "VL1 failed for {input}");
        assert!(
            !res.text.contains("MIIEp"),
            "base64 key leaked: {}",
            res.text
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("vl1 idempotent");
        assert_eq!(second.text, res.text);
    }

    // VL2: High-entropy secrets wrapped in <...>, ${...}, {{...}} must be rejected,
    // while genuine placeholders and env var names remain clean.
    let vl2_secrets = [
        r#"password = "<Xk9mP2vQ8nL4rT7y>""#,
        r#"password = "${Tr0ub4dor&3!RealSecret}""#,
        r#"password = "{{Tr0ub4dor&3!RealSecret}}""#,
        r#"password = "${Xk9mP2vQ8nL4rT7y}""#,
        r#"password = "{{Xk9mP2vQ8nL4rT7y}}""#,
        r#"password = <Xk9mP2vQ8nL4rT7y>"#,
        r#"https://admin:${Xk9mP2vQ8nL4rT7y}@db.prod.internal/app"#,
    ];
    for input in vl2_secrets {
        let res = redact(input, PrivacyMode::Strict).expect("redact vl2");
        assert!(res.rejected, "VL2 must reject wrapped secret: {input}");
        assert!(
            !res.findings.is_empty(),
            "VL2 must report findings for {input}"
        );
        let second = redact(&res.text, PrivacyMode::Redact).expect("vl2 idempotent");
        assert_eq!(second.text, res.text);
    }
    let vl2_benign = [
        r#"password = "<redacted>""#,
        r#"password = "<DB_PASSWORD>""#,
        r#"api_key = "<your-api-key>""#,
        r#"db_pass = "${DATABASE_PASSWORD}""#,
        r#"secret = "{{ vault_jwt_secret }}""#,
        r#"secret = "{{ secrets.DB_PASS }}""#,
        r#"api_key = $OPENAI_API_KEY"#,
        r#"token = "%AUTH_TOKEN%""#,
    ];
    for input in vl2_benign {
        let res = redact(input, PrivacyMode::Strict).expect("redact vl2 benign");
        assert!(
            !res.rejected,
            "VL2 benign placeholder must stay clean: {input} -> {:?}",
            res.findings
        );
        assert_eq!(res.text, input);
    }

    // VL3: RFC 3986 sub-delims `(`, `)`, `;`, `,` in URL passwords + additional URL schemes.
    let vl3_cases = [
        (
            "postgres://admin:S3cr3t(1)Pass!@db.prod.internal:5432/app",
            "postgres://[REDACTED:url_credentials]@db.prod.internal:5432/app",
        ),
        (
            "https://admin:S3cr3t;Pass123!@api.prod.internal/v1",
            "https://[REDACTED:url_credentials]@api.prod.internal/v1",
        ),
        (
            "https://admin:S3cr3t,Pass123!@api.prod.internal/v1",
            "https://[REDACTED:url_credentials]@api.prod.internal/v1",
        ),
        (
            "(https://admin:S3cr3t(1)Pass!@db.prod.internal)",
            "(https://[REDACTED:url_credentials]@db.prod.internal)",
        ),
        (
            "ftp://deploy:FtpPass99!@files.example.internal/pub",
            "ftp://[REDACTED:url_credentials]@files.example.internal/pub",
        ),
        (
            "sftp://deploy:SftpPass99!@files.example.internal/pub",
            "sftp://[REDACTED:url_credentials]@files.example.internal/pub",
        ),
        (
            "wss://svc:WsToken99!@stream.example.internal/live",
            "wss://[REDACTED:url_credentials]@stream.example.internal/live",
        ),
        (
            "smtp://mailer:SmtpPass99!@mail.example.internal:587",
            "smtp://[REDACTED:url_credentials]@mail.example.internal:587",
        ),
        (
            "ldap://cnadmin:LdapPass99!@dir.example.internal:389",
            "ldap://[REDACTED:url_credentials]@dir.example.internal:389",
        ),
        // Passwords containing BOTH `@` and RFC 3986 sub-delims `,` / `;` / `)` / `.`
        (
            "sftp://alice:MyP@ss,123@files.internal/pub",
            "sftp://[REDACTED:url_credentials]@files.internal/pub",
        ),
        (
            "https://admin:P@ss;123@api.prod.internal/v1",
            "https://[REDACTED:url_credentials]@api.prod.internal/v1",
        ),
        (
            "postgres://admin:P@ss,123@db.prod.internal:5432/app",
            "postgres://[REDACTED:url_credentials]@db.prod.internal:5432/app",
        ),
        (
            "https://admin:P@ss)123@api.prod.internal/v1",
            "https://[REDACTED:url_credentials]@api.prod.internal/v1",
        ),
        (
            "https://admin:P@ss.1,23@api.prod.internal/v1",
            "https://[REDACTED:url_credentials]@api.prod.internal/v1",
        ),
        // Adjacent URLs separated by `,` without whitespace keep separate redactions
        (
            "https://admin:S3cr3tPass!@db,https://u:S3cr3t2!@api.internal/v1",
            "https://[REDACTED:url_credentials]@db,https://[REDACTED:url_credentials]@api.internal/v1",
        ),
        (
            "(https://admin:S3cr3t(1)Pass!@db)",
            "(https://[REDACTED:url_credentials]@db)",
        ),
    ];
    for (input, expected) in vl3_cases {
        let res = redact(input, PrivacyMode::Strict).expect("redact vl3");
        assert!(res.rejected, "VL3 must reject URL creds: {input}");
        assert_eq!(res.text, expected, "VL3 mismatch for {input}");
        let second = redact(&res.text, PrivacyMode::Redact).expect("vl3 idempotent");
        assert_eq!(second.text, res.text);
    }

    // VL5: Hyphenated PEM labels (`RSA-PSS PRIVATE KEY`) + OpenAI `sk-admin-` / `sk-None-`.
    let rsa_pss = [
        "-----BEGIN RSA-PSS ",
        "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\n-----END RSA-PSS ",
        "PRIVATE KEY-----",
    ]
    .concat();
    let pss_res = redact(&rsa_pss, PrivacyMode::Strict).expect("redact rsa-pss");
    assert!(pss_res.rejected);
    assert_eq!(pss_res.text, "[REDACTED:pem_private_key]");

    for openai in [
        "sk-admin-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        "sk-None-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
    ] {
        let res = redact(openai, PrivacyMode::Strict).expect("redact openai");
        assert!(res.rejected, "VL5 must reject {openai}");
        assert_eq!(res.text, "[REDACTED:openai_key]");
    }
}
