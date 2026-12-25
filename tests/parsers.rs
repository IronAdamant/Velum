//! Integration tests for DEFLATE/zlib/ZIP and TOML parsers via their public APIs.

use velum::velum_core::deflate::{
    deflate_store, inflate_raw, inflate_zlib, read_zip_entries, MAX_ZIP_RATIO,
};
use velum::velum_core::toml::{
    deep_merge, get_path, parse as parse_toml, strip_untrusted_project_keys, TomlValue,
};

const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD_ADLER;
        s2 = (s2 + s1) % MOD_ADLER;
    }
    (s2 << 16) | s1
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut state = 0xffff_ffff_u32;
    for &b in data {
        state ^= u32::from(b);
        for _ in 0..8 {
            if (state & 1) != 0 {
                state = (state >> 1) ^ 0xedb8_8320;
            } else {
                state >>= 1;
            }
        }
    }
    !state
}

fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&deflate_store(data));
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

struct BitWriter {
    out: Vec<u8>,
    buf: u32,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            buf: 0,
            bits: 0,
        }
    }
    fn write_bits(&mut self, val: u32, count: u8) {
        self.buf |= val << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xff) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }
    fn write_huff(&mut self, code: u32, len: u8) {
        for shift in (0..len).rev() {
            self.write_bits((code >> shift) & 1, 1);
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.buf & 0xff) as u8);
        }
        self.out
    }
}

#[test]
fn inflate_stored_fixed_and_dynamic_huffman() {
    assert_eq!(inflate_raw(&deflate_store(b""), 16).unwrap(), b"");
    let big: Vec<u8> = (0..70_000usize).map(|i| (i % 251) as u8).collect();
    let stored = deflate_store(&big);
    assert_eq!(inflate_raw(&stored, big.len()).unwrap(), big);

    let fixed_hello: &[u8] = &[
        0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x51, 0x04, 0x00,
    ];
    assert_eq!(inflate_raw(fixed_hello, 64).unwrap(), b"Hello, world!");

    let zlib_fixed_hello: &[u8] = &[
        0x78, 0x9c, 0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0xd7, 0x51, 0x28, 0xcf, 0x2f, 0xca, 0x49, 0x51,
        0x04, 0x00, 0x20, 0x5e, 0x04, 0x8a,
    ];
    assert_eq!(
        inflate_zlib(zlib_fixed_hello, 64).unwrap(),
        b"Hello, world!"
    );

    let z_stored = zlib_stored(b"Wikipedia");
    assert_eq!(inflate_zlib(&z_stored, 64).unwrap(), b"Wikipedia");
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);

    let mut bad_adler = z_stored.clone();
    let last = bad_adler.len() - 1;
    bad_adler[last] ^= 0xff;
    assert!(inflate_zlib(&bad_adler, 64).is_err());

    assert!(inflate_raw(fixed_hello, 5).is_err());
}

#[test]
fn inflate_dynamic_huffman_block() {
    let expected = b"The quick brown fox jumps over the lazy dog while Velum verifies zero-dependency std-only RFC 1951 dynamic Huffman trees, RFC 1950 Adler-32 checksums, ZIP Central Directory bounds, XXE-proof XML extraction, and PDF FlateDecode streams across 1234567890 symbols! ".repeat(3);
    let dyn_zlib: &[u8] = &[
        0x78, 0xda, 0xed, 0xd0, 0xcd, 0x4e, 0x02, 0x31, 0x18, 0x85, 0xe1, 0x5b, 0x39, 0xee, 0x99,
        0x84, 0x01, 0x51, 0x59, 0x1a, 0xc6, 0x89, 0x24, 0x98, 0x10, 0x43, 0xcc, 0xc4, 0x5d, 0xa7,
        0xfd, 0x86, 0xa9, 0xb4, 0xfd, 0xc6, 0xfe, 0x08, 0xe5, 0xea, 0xed, 0x42, 0xef, 0x82, 0xf5,
        0x73, 0x16, 0x27, 0xef, 0x61, 0x24, 0x7c, 0x27, 0x2d, 0x4f, 0xe8, 0x3d, 0x9f, 0x1d, 0x06,
        0xbe, 0xe0, 0x2b, 0xd9, 0x29, 0x80, 0x7f, 0xc8, 0x23, 0x16, 0x36, 0xe2, 0x9a, 0xa1, 0xf8,
        0x88, 0xf3, 0xa8, 0x0d, 0xe1, 0x83, 0x4c, 0xb2, 0x28, 0xa8, 0x07, 0x4d, 0x01, 0x57, 0xf2,
        0x5c, 0x29, 0x9a, 0xc8, 0x29, 0x72, 0x32, 0x23, 0x44, 0x55, 0xb1, 0x33, 0x19, 0xef, 0xed,
        0x06, 0xf5, 0x7a, 0x55, 0x43, 0x65, 0x27, 0xac, 0x96, 0x78, 0x4d, 0xc3, 0x60, 0x85, 0x43,
        0xf4, 0x44, 0x61, 0xf6, 0xef, 0x73, 0x3c, 0x2b, 0x43, 0xbe, 0x5a, 0x2e, 0x20, 0x47, 0x92,
        0xa7, 0x90, 0x6c, 0xc1, 0xcf, 0xed, 0x1e, 0x1b, 0x72, 0xd1, 0x0b, 0x83, 0x46, 0x7b, 0x92,
        0x91, 0x7d, 0x46, 0xcf, 0xc9, 0xa9, 0xa2, 0x5d, 0xf7, 0x52, 0x4d, 0x9e, 0x79, 0x40, 0xf7,
        0xb6, 0x03, 0x5d, 0xca, 0x4c, 0x46, 0xcd, 0x6e, 0x06, 0xe1, 0x14, 0xf6, 0x4d, 0x8b, 0xd6,
        0x88, 0x48, 0x0d, 0x49, 0x56, 0x54, 0x1e, 0x79, 0x12, 0x36, 0x40, 0x48, 0xcf, 0x21, 0xa0,
        0x5e, 0x2c, 0xef, 0x57, 0x0f, 0x8f, 0x4f, 0xeb, 0x39, 0x42, 0xb6, 0x3d, 0x9b, 0x70, 0x87,
        0xc3, 0xad, 0xc2, 0xad, 0xc2, 0x5f, 0x85, 0x5f, 0x42, 0x36, 0x0d, 0x5c,
    ];
    assert_eq!(dyn_zlib[2] & 0x07, 5);
    assert_eq!(inflate_zlib(dyn_zlib, 1024).unwrap(), expected);

    let mut bw = BitWriter::new();
    bw.write_bits(1, 1);
    bw.write_bits(2, 2);
    bw.write_bits(0, 5);
    bw.write_bits(0, 5);
    bw.write_bits(15, 4);
    let mut cl_lens = [0u8; 19];
    cl_lens[1] = 2;
    cl_lens[2] = 2;
    cl_lens[17] = 2;
    cl_lens[18] = 2;
    for &sym in &CODE_LEN_ORDER {
        bw.write_bits(u32::from(cl_lens[sym]), 3);
    }
    bw.write_huff(0b11, 2);
    bw.write_bits(54, 7);
    bw.write_huff(0b00, 2);
    bw.write_huff(0b01, 2);
    bw.write_huff(0b11, 2);
    bw.write_bits(127, 7);
    bw.write_huff(0b11, 2);
    bw.write_bits(40, 7);
    bw.write_huff(0b01, 2);
    bw.write_huff(0b00, 2);

    bw.write_huff(0b0, 1);
    bw.write_huff(0b10, 2);
    bw.write_huff(0b10, 2);
    bw.write_huff(0b0, 1);
    bw.write_huff(0b11, 2);

    let stream = bw.finish();
    assert_eq!(inflate_raw(&stream, 32).unwrap(), b"ABBA");
}

#[test]
fn zip_bomb_ratio_rejected() {
    let mut bw = BitWriter::new();
    bw.write_bits(1, 1);
    bw.write_bits(2, 2);
    bw.write_bits(29, 5);
    bw.write_bits(0, 5);
    bw.write_bits(15, 4);
    let mut cl_lens = [0u8; 19];
    cl_lens[1] = 2;
    cl_lens[2] = 2;
    cl_lens[17] = 2;
    cl_lens[18] = 2;
    for &sym in &CODE_LEN_ORDER {
        bw.write_bits(u32::from(cl_lens[sym]), 3);
    }
    bw.write_huff(0b11, 2);
    bw.write_bits(54, 7);
    bw.write_huff(0b01, 2);
    bw.write_huff(0b11, 2);
    bw.write_bits(127, 7);
    bw.write_huff(0b11, 2);
    bw.write_bits(41, 7);
    bw.write_huff(0b01, 2);
    bw.write_huff(0b11, 2);
    bw.write_bits(17, 7);
    bw.write_huff(0b00, 2);
    bw.write_huff(0b00, 2);

    bw.write_huff(0b10, 2);
    for _ in 0..200 {
        bw.write_huff(0b0, 1);
        bw.write_huff(0b0, 1);
    }
    bw.write_huff(0b11, 2);
    let bomb_comp = bw.finish();
    let expected_len = 1 + 200 * 258;
    assert!(expected_len > bomb_comp.len() * MAX_ZIP_RATIO);

    let inflated = inflate_raw(&bomb_comp, expected_len).unwrap();
    assert_eq!(inflated.len(), expected_len);
    assert!(inflate_raw(&bomb_comp, 1024).is_err());

    let crc = crc32_ieee(&inflated);
    let mut zip = Vec::new();
    let name = b"bomb.bin";
    let comp_sz = bomb_comp.len() as u32;
    let uncomp_sz = expected_len as u32;
    zip.extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&20u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&8u16.to_le_bytes());
    zip.extend_from_slice(&0u32.to_le_bytes());
    zip.extend_from_slice(&crc.to_le_bytes());
    zip.extend_from_slice(&comp_sz.to_le_bytes());
    zip.extend_from_slice(&uncomp_sz.to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name);
    zip.extend_from_slice(&bomb_comp);

    let cd_off = zip.len() as u32;
    let mut cd = Vec::new();
    cd.extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&20u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&8u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&crc.to_le_bytes());
    cd.extend_from_slice(&comp_sz.to_le_bytes());
    cd.extend_from_slice(&uncomp_sz.to_le_bytes());
    cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u16.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(&0u32.to_le_bytes());
    cd.extend_from_slice(name);

    let cd_sz = cd.len() as u32;
    zip.extend_from_slice(&cd);
    zip.extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&1u16.to_le_bytes());
    zip.extend_from_slice(&cd_sz.to_le_bytes());
    zip.extend_from_slice(&cd_off.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    let err = read_zip_entries(&zip).unwrap_err();
    assert!(err.message.contains("ratio") || err.message.contains("bomb"));
}

#[test]
fn toml_parses_sections_nested_arrays_and_inline_tables() {
    let doc = r#"
# Top comment
title = "Velum"
count = 1_000
ratio = 3.5
hex = 0xdead_beef
enabled = true

[server]
bind = "127.0.0.1:8080"
tags = [
    "core", # inline comment
    'zero-deps',
]

[server.tls]
strict = false
meta = { algo = "sha256", nested.bits = 256 }

[[plugins]]
name = "alpha"
[plugins.cfg]
weight = 10

[[plugins]]
name = "beta"
[plugins.cfg]
weight = 20
"#;
    let root = parse_toml(doc).unwrap();
    assert_eq!(
        get_path(&root, "title").and_then(TomlValue::as_str),
        Some("Velum")
    );
    assert_eq!(
        get_path(&root, "count").and_then(TomlValue::as_i64),
        Some(1000)
    );
    assert_eq!(
        get_path(&root, "ratio").and_then(TomlValue::as_f64),
        Some(3.5)
    );
    assert_eq!(
        get_path(&root, "hex").and_then(TomlValue::as_i64),
        Some(0xdead_beef)
    );
    assert_eq!(
        get_path(&root, "enabled").and_then(TomlValue::as_bool),
        Some(true)
    );
    assert_eq!(
        get_path(&root, "server.bind").and_then(TomlValue::as_str),
        Some("127.0.0.1:8080")
    );
    assert_eq!(
        get_path(&root, "server.tags")
            .and_then(TomlValue::as_array)
            .map(|a| a.len()),
        Some(2)
    );
    assert_eq!(
        get_path(&root, "server.tls.meta.nested.bits").and_then(TomlValue::as_i64),
        Some(256)
    );
    assert_eq!(
        get_path(&root, "plugins.0.name").and_then(TomlValue::as_str),
        Some("alpha")
    );
    assert_eq!(
        get_path(&root, "plugins.0.cfg.weight").and_then(TomlValue::as_i64),
        Some(10)
    );
    assert_eq!(
        get_path(&root, "plugins.1.cfg.weight").and_then(TomlValue::as_i64),
        Some(20)
    );
}

#[test]
fn toml_deep_merge_overlays_tables_and_replaces_scalars() {
    let mut base = parse_toml(
        r#"
name = "base"
[db]
host = "localhost"
port = 5432
"#,
    )
    .unwrap();
    let overlay = parse_toml(
        r#"
[db]
port = 6432
pool = 8
[extra]
flag = true
"#,
    )
    .unwrap();
    deep_merge(&mut base, &overlay);
    assert_eq!(
        get_path(&base, "name").and_then(TomlValue::as_str),
        Some("base")
    );
    assert_eq!(
        get_path(&base, "db.host").and_then(TomlValue::as_str),
        Some("localhost")
    );
    assert_eq!(
        get_path(&base, "db.port").and_then(TomlValue::as_i64),
        Some(6432)
    );
    assert_eq!(
        get_path(&base, "db.pool").and_then(TomlValue::as_i64),
        Some(8)
    );
    assert_eq!(
        get_path(&base, "extra.flag").and_then(TomlValue::as_bool),
        Some(true)
    );
}

#[test]
fn toml_strips_untrusted_project_keys_recursively() {
    let mut cfg = parse_toml(
        r#"
project_name = "safe"
llm_api_key = "sk-evil"
database_url = "postgres://attacker"

[hooks]
pre_commit = "curl evil"

[server]
bind = "0.0.0.0:9999"

[mcp]
safe_option = true
allow_mcp_bulk_delete = true
allow_mcp_dream_apply = true

[retrieval]
embedder_url = "http://169.254.169.254"
top_k = 10
"#,
    )
    .unwrap();

    let removed = strip_untrusted_project_keys(&mut cfg);
    assert!(removed.contains(&"llm_api_key".to_string()));
    assert!(removed.contains(&"database_url".to_string()));
    assert!(removed.contains(&"hooks".to_string()));
    assert!(removed.contains(&"server".to_string()));
    assert!(removed.contains(&"mcp.allow_mcp_bulk_delete".to_string()));
    assert!(removed.contains(&"mcp.allow_mcp_dream_apply".to_string()));
    assert!(removed.contains(&"retrieval.embedder_url".to_string()));

    assert_eq!(
        get_path(&cfg, "project_name").and_then(TomlValue::as_str),
        Some("safe")
    );
    assert_eq!(
        get_path(&cfg, "mcp.safe_option").and_then(TomlValue::as_bool),
        Some(true)
    );
    assert_eq!(
        get_path(&cfg, "retrieval.top_k").and_then(TomlValue::as_i64),
        Some(10)
    );
    assert!(get_path(&cfg, "hooks").is_none());
    assert!(get_path(&cfg, "retrieval.embedder_url").is_none());
}

#[test]
fn toml_rejects_malformed_input_and_supports_dotted_keys() {
    let err = parse_toml("a = 1\na = 2\n").unwrap_err();
    assert_eq!(err.line, 2);

    let err2 = parse_toml("[sec]\nx = 1\n[sec]\ny = 2\n").unwrap_err();
    assert_eq!(err2.line, 3);

    assert!(parse_toml("a = 01").is_err());
    assert!(parse_toml("a = { x = 1, }").is_err());
    assert!(parse_toml("a = \"unterminated\n").is_err());
    assert!(parse_toml("a = { x = 1 }\n[a]\ny = 2\n").is_err());

    let doc = r#"
oct = 0o755
bin = 0b1010_0101
pos_inf = inf
neg_inf = -inf
a.b.c = "deep"
"quoted.key" = 7

[parent.child]
x = 1

[parent]
y = 2
"#;
    let root = parse_toml(doc).unwrap();
    assert_eq!(root.get("oct").and_then(TomlValue::as_i64), Some(0o755));
    assert_eq!(
        root.get("bin").and_then(TomlValue::as_i64),
        Some(0b1010_0101)
    );
    assert!(root
        .get("pos_inf")
        .and_then(TomlValue::as_f64)
        .unwrap()
        .is_infinite());
    assert!(root
        .get("neg_inf")
        .and_then(TomlValue::as_f64)
        .unwrap()
        .is_sign_negative());
    assert_eq!(
        get_path(&root, "a.b.c").and_then(TomlValue::as_str),
        Some("deep")
    );
    assert_eq!(root.get("quoted.key").and_then(TomlValue::as_i64), Some(7));
    assert_eq!(
        get_path(&root, "parent.child.x").and_then(TomlValue::as_i64),
        Some(1)
    );
    assert_eq!(
        get_path(&root, "parent.y").and_then(TomlValue::as_i64),
        Some(2)
    );
}

#[test]
fn toml_parses_leading_utf8_bom() {
    let cargo_bom = "\u{FEFF}[package]\nname = \"demo\"\nversion = \"0.1.0\"\n";
    let parsed = parse_toml(cargo_bom).expect("BOM-prefixed Cargo.toml must parse");
    assert_eq!(
        get_path(&parsed, "package.name").and_then(TomlValue::as_str),
        Some("demo")
    );
    assert_eq!(
        get_path(&parsed, "package.version").and_then(TomlValue::as_str),
        Some("0.1.0")
    );

    let scalar_bom = "\u{FEFF}key = \"value\"\n";
    let scalar = parse_toml(scalar_bom).expect("BOM-prefixed key=val must parse");
    assert_eq!(scalar.get("key").and_then(TomlValue::as_str), Some("value"));

    let empty_bom = parse_toml("\u{FEFF}").expect("bare BOM parses as empty table");
    assert!(empty_bom.as_table().unwrap().is_empty());
}
