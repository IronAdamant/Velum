//! Conformance tests for `velum_core::stamp` against Sigillum's frozen
//! `conformance/vectors.json` (copied here as `conformance/stamp-vectors.json`).

use velum::velum_core::crypto::hex_decode;
use velum::velum_core::json::JsonValue;
use velum::velum_core::stamp::sha256::{digest, hex, Sha256};
use velum::velum_core::stamp::{canonicalise, hash, verify, CanonError, Scheme, Stamp};

#[test]
fn stamp_conformance_vectors_all_pass() {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/conformance/stamp-vectors.json"
    ))
    .expect("read conformance/stamp-vectors.json");
    let doc = JsonValue::parse(&text).expect("parse stamp-vectors.json");
    let cases = doc
        .get("cases")
        .and_then(JsonValue::as_array)
        .expect("cases array");
    assert!(cases.len() >= 30);

    let field = |c: &JsonValue, k: &str| c.get(k).and_then(JsonValue::as_str).map(str::to_string);
    for c in cases {
        let name = field(c, "name").expect("case name");
        let scheme =
            Scheme::from_name(&field(c, "scheme").expect("case scheme")).expect("known scheme");
        let input = match (field(c, "input"), field(c, "input_hex")) {
            (Some(t), None) => t.into_bytes(),
            (None, Some(h)) => hex_decode(&h).expect("valid input_hex"),
            _ => panic!("{name}: expected input or input_hex"),
        };
        if let Some(err) = field(c, "error") {
            assert_eq!(err, "not-utf8", "{name}");
            assert!(
                matches!(
                    canonicalise(&input, scheme),
                    Err(CanonError::NotUtf8 { .. })
                ),
                "{name}"
            );
            continue;
        }
        if let Some(canonical) = field(c, "canonical") {
            assert_eq!(
                canonicalise(&input, scheme).expect("canonicalise"),
                canonical.as_bytes(),
                "{name}"
            );
        }
        let stamp_str = field(c, "stamp").expect("stamp field");
        let stamp = Stamp::parse(&stamp_str).expect("parse stamp");
        assert_eq!(hash(&input, scheme).expect("hash"), stamp, "{name}");
        assert_eq!(
            hash(&input, scheme).expect("hash").to_string(),
            stamp_str,
            "{name}"
        );
        assert!(verify(&input, &stamp).expect("verify").matches, "{name}");
    }
}

#[test]
fn stamp_parse_verify_and_sha256_facade() {
    let s = hash(b"hello", Scheme::C1).unwrap();
    let text = s.to_string();
    assert_eq!(
        text,
        "sha256-c1:5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
    );
    assert_eq!(Stamp::parse(&text).unwrap(), s);
    let upper = format!("sha256-c1:{}", text["sha256-c1:".len()..].to_uppercase());
    assert_eq!(Stamp::parse(&upper).unwrap(), s);
    assert!(Stamp::parse(&text.to_uppercase()).is_err());
    assert!(Stamp::parse(&text.replacen("sha256-c1", "c1", 1)).is_err());
    assert_eq!(Stamp::parse(&format!("  {text}\n")).unwrap(), s);
    assert!(Stamp::parse(&text.replacen("c1", "c2", 1))
        .unwrap_err()
        .0
        .contains("unknown scheme"));
    assert!(Stamp::parse("sha256-c1:abc").is_err());
    assert!(Stamp::parse(&format!("sha256:{}", "g".repeat(64))).is_err());

    let bare = hex(&s.digest);
    assert!(Stamp::parse(&bare).is_err());
    assert_eq!(Stamp::parse_or_bare(&bare, Scheme::C1).unwrap(), s);
    assert_eq!(
        Stamp::parse_or_bare(&bare, Scheme::Raw).unwrap().scheme,
        Scheme::Raw
    );

    // Drift detection.
    let v_same = verify(b"hello\r\n", &s).unwrap();
    assert!(v_same.matches);
    let v_diff = verify(b"world\n", &s).unwrap();
    assert!(!v_diff.matches);
    assert_ne!(v_diff.actual, s);

    // Raw distinguishes CRLF from LF.
    let r = hash(b"x\n", Scheme::Raw).unwrap();
    assert!(!verify(b"x\r\n", &r).unwrap().matches);

    // Binary rejected under C1, accepted under Raw.
    assert_eq!(
        hash(b"\x00\xFF", Scheme::C1),
        Err(CanonError::NotUtf8 { offset: 1 })
    );
    assert!(hash(b"\x00\xFF", Scheme::Raw).is_ok());

    // Compatibility facade matches streaming & one-shot across chunk sizes.
    let data: Vec<u8> = (0..1280u32).map(|i| (i % 256) as u8).collect();
    let want = "d414b085826eb06778483ba35564dc849e643359f69ed9747878ba6e54985bed";
    assert_eq!(hex(&digest(&data)), want);
    for step in [1, 3, 55, 56, 63, 64, 65, 127, 1000] {
        let mut h = Sha256::new();
        for chunk in data.chunks(step) {
            h.update(chunk);
        }
        assert_eq!(hex(&h.finish()), want, "step {step}");
    }
}
