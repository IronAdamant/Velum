//! Tests for `velum_core::crypto`: SHA-256, SHA-1, CRC32C, ct_eq, hex,
//! `id_bytes`/`id_hex`, `random_bytes`/`random_hex`, and `uuid_v7`.

use velum::velum_core::crypto::{
    crc32c, crc32c_update, ct_eq, hex_decode, hex_encode, id_bytes, id_hex, random_bytes,
    random_hex, sha1_hex, sha256, sha256_hex, sha256_hex_prefix, uuid_v7, Sha1, Sha256,
};

#[test]
fn sha256_nist_vectors_and_streaming() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(sha256_hex_prefix(b"abc", 12), "ba7816bf8f01");
    assert_eq!(sha256_hex_prefix(b"abc", 0), "");
    assert_eq!(sha256_hex_prefix(b"abc", 99), sha256_hex(b"abc"));

    let mut h = Sha256::new();
    h.update(b"abcdbcdecdefdefgefgh");
    h.update(b"fghighijhijkijkljklmklmnlmnomnop");
    h.update(b"nopq");
    assert_eq!(
        h.finalize_hex(),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    let mut big = Sha256::new();
    let chunk = [b'a'; 1000];
    for _ in 0..1000 {
        big.update(&chunk);
    }
    assert_eq!(
        hex_encode(&big.finish()),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );

    let data: Vec<u8> = (0..200u32).map(|i| (i % 256) as u8).collect();
    for n in 0..=200 {
        let mut s = Sha256::new();
        s.update(&data[..n / 2]);
        s.update(&data[n / 2..n]);
        assert_eq!(s.finalize(), sha256(&data[..n]), "len {n}");
    }
}

#[test]
fn sha1_rfc3174_vectors() {
    assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
        sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    let mut h = Sha1::new();
    h.update(b"a");
    h.update(b"bc");
    assert_eq!(
        hex_encode(&h.finalize()),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}

#[test]
fn crc32c_rfc3720_vectors() {
    assert_eq!(crc32c(b""), 0x0000_0000);
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    assert_eq!(crc32c(&[0u8; 32]), 0x8a91_36aa);
    assert_eq!(crc32c(&[0xffu8; 32]), 0x62a8_ab43);
    let seq: Vec<u8> = (0u8..32).collect();
    assert_eq!(crc32c(&seq), 0x46dd_794e);
    let part = crc32c_update(0, b"1234");
    assert_eq!(crc32c_update(part, b"56789"), 0xe306_9283);
}

#[test]
fn ct_eq_and_hex_roundtrip() {
    assert!(ct_eq(b"secret", b"secret"));
    assert!(!ct_eq(b"secret", b"secreT"));
    assert!(!ct_eq(b"secret", b"short"));
    assert!(ct_eq(b"", b""));

    let raw = [0x00, 0x0f, 0xde, 0xad, 0xbe, 0xef];
    let enc = hex_encode(&raw);
    assert_eq!(enc, "000fdeadbeef");
    assert_eq!(hex_decode(&enc).as_deref(), Some(raw.as_slice()));
    assert_eq!(hex_decode("000FDEADBEEF").as_deref(), Some(raw.as_slice()));
    assert_eq!(hex_decode("abc"), None);
    assert_eq!(hex_decode("zz"), None);
}

#[test]
fn id_bytes_random_bytes_and_uuid_v7_properties() {
    let i1 = id_bytes(32);
    let i2 = id_bytes(32);
    assert_eq!(i1.len(), 32);
    assert_ne!(i1, i2);
    assert_eq!(id_bytes(0).len(), 0);
    assert_eq!(id_hex(16).len(), 32);
    assert!(hex_decode(&id_hex(16)).is_some());

    #[cfg(unix)]
    {
        let r1 = random_bytes(32).expect("unix /dev/urandom");
        let r2 = random_bytes(32).expect("unix /dev/urandom");
        assert_eq!(r1.len(), 32);
        assert_ne!(r1, r2);
        assert_eq!(random_bytes(0).unwrap().len(), 0);
        let rh = random_hex(16).expect("unix random_hex");
        assert_eq!(rh.len(), 32);
        assert!(hex_decode(&rh).is_some());
    }

    #[cfg(not(unix))]
    {
        let err = random_bytes(32).expect_err("non-unix must refuse without OS CSPRNG");
        assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
        assert!(err.to_string().contains("id_bytes"));
        let err_hex = random_hex(16).expect_err("non-unix random_hex must fail");
        assert_eq!(err_hex.kind(), std::io::ErrorKind::Unsupported);
    }

    let mut prev = uuid_v7();
    for _ in 0..64 {
        let cur = uuid_v7();
        assert_eq!(cur.len(), 36);
        assert_eq!(cur.as_bytes()[14], b'7');
        assert!(matches!(cur.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert!(
            cur > prev,
            "UUIDv7 must be strictly monotonic: {prev} vs {cur}"
        );
        prev = cur;
    }
}
