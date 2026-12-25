//! Integration tests for Velum v0.3.x shared output and readiness primitives:
//! `velum_core::health` and `velum_core::compact`.

use velum::velum_core::compact::{
    floor_char_boundary, shape_json_items, shape_json_object, shape_text, truncate_utf8,
    CompactConfig, DEFAULT_MAX_BYTES,
};
use velum::velum_core::health::{indexing_progress_json, HealthState, ReadyEnvelope};
use velum::velum_core::json::JsonValue;
use velum::velum_core::os_tools::ToolLedgerState;

fn json_str<'a>(val: &'a JsonValue, key: &str) -> Option<&'a str> {
    val.get(key).and_then(JsonValue::as_str)
}

// ---------------------------------------------------------------------------
// 1. health.rs: 5-state HealthState vs ToolLedgerState + ReadyEnvelope JSON
// ---------------------------------------------------------------------------

#[test]
fn health_state_and_ready_envelope_serialization() {
    let cases = [
        (HealthState::Unindexed, "UNINDEXED", false, false, false),
        (HealthState::Indexing, "INDEXING", false, true, false),
        (HealthState::ReadyEmpty, "READY_EMPTY", true, false, false),
        (HealthState::Ready, "READY", true, false, false),
        (HealthState::Error, "ERROR", false, false, true),
    ];
    for (v, wire, ready, indexing, err) in cases {
        assert_eq!(
            (v.as_str(), v.to_string(), HealthState::parse(wire)),
            (wire, wire.into(), Some(v))
        );
        assert_eq!(
            (v.is_ready(), v.is_indexing(), v.is_error()),
            (ready, indexing, err)
        );
    }

    // Strictly distinct from every ToolLedgerState verification value.
    for ledger in [
        ToolLedgerState::Pass,
        ToolLedgerState::Fail,
        ToolLedgerState::NotInstalled,
        ToolLedgerState::UnsupportedEnv,
        ToolLedgerState::NotRun,
    ] {
        let upper = ledger.as_str().to_ascii_uppercase();
        assert!(HealthState::parse(&upper).is_none() && upper.parse::<HealthState>().is_err());
    }

    let env = ReadyEnvelope::new("chisel", "0.30.0", HealthState::Unindexed, "no index yet")
        .with_state("cold")
        .with_fix("chisel index --warm")
        .with_behind_commits(5)
        .with_analysed_at("2026-12-25T12:00:00Z");
    assert!(env.is_consistent());
    let json = env.to_json();
    let keys: Vec<&str> = json
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "tool",
            "version",
            "ready",
            "health",
            "state",
            "summary",
            "fix",
            "behind_commits",
            "analysed_at"
        ]
    );
    assert_eq!(json.get("ready").and_then(JsonValue::as_bool), Some(false));
    assert_eq!(json_str(&json, "health"), Some("UNINDEXED"));
    assert_eq!(ReadyEnvelope::from_json(&json).unwrap(), env);

    let prog = indexing_progress_json("stele", "job-7", "120/500 files");
    assert_eq!(
        (json_str(&prog, "status"), json_str(&prog, "health")),
        (Some("indexing"), Some("INDEXING"))
    );
}

// ---------------------------------------------------------------------------
// 2. compact.rs: <=2048 bounds, verbose opt-in, UTF-8 safety, metadata
// ---------------------------------------------------------------------------

#[test]
fn compact_shaper_bounds_utf8_and_verbose_override() {
    // Multi-byte UTF-8 boundary checks across 1-, 2-, 3-, and 4-byte scalars.
    let multi = "Aé漢🦀".repeat(600);
    for cap in [0, 1, 2, 3, 4, 5, 17, 128, 512, DEFAULT_MAX_BYTES] {
        let b = floor_char_boundary(&multi, cap);
        assert!(b <= cap && multi.is_char_boundary(b) && truncate_utf8(&multi, cap).len() <= cap);
        let shaped = shape_text(&multi, &CompactConfig::compact(cap));
        assert!(
            shaped.text.len() <= cap
                && shaped.truncated
                && shaped.truncated_count > 0
                && shaped.verbose_hint.is_some()
        );
    }

    // Default 2048-byte limit vs verbose opt-in on JSON items.
    let items: Vec<JsonValue> = (0..120)
        .map(|i| {
            JsonValue::object(vec![
                ("id", JsonValue::Int(i)),
                ("note", JsonValue::Str(format!("entry-{i}-🦀-café-payload"))),
            ])
        })
        .collect();

    let compact = shape_json_items(
        vec![("tool", JsonValue::Str("mnema".into()))],
        "results",
        items.clone(),
        &CompactConfig::default().with_hint("Re-run with verbose: true"),
    );
    assert!(
        compact.truncated
            && compact.serialized.len() <= DEFAULT_MAX_BYTES
            && compact.truncated_count > 0
    );
    assert_eq!(
        json_str(&compact.value, "verbose_hint"),
        Some("Re-run with verbose: true")
    );
    assert!(JsonValue::parse(&compact.serialized).is_ok());

    let verbose = shape_json_items(
        vec![("tool", JsonValue::Str("mnema".into()))],
        "results",
        items,
        &CompactConfig::verbose(),
    );
    assert!(
        !verbose.truncated
            && verbose.truncated_count == 0
            && verbose.serialized.len() > DEFAULT_MAX_BYTES
    );

    // Arbitrary oversized JSON object shrinks cleanly within custom budget.
    let rows = (0..80)
        .map(|i| JsonValue::Str(format!("row-{i}")))
        .collect();
    let huge_obj = JsonValue::object(vec![
        (
            "project_root",
            JsonValue::Str(r"D:\Coding Projects\Velum".into()),
        ),
        ("long_summary", JsonValue::Str("🦀".repeat(1200))),
        ("entries", JsonValue::Array(rows)),
    ]);
    let shaped_obj = shape_json_object(huge_obj, &CompactConfig::compact(384));
    assert!(
        shaped_obj.truncated
            && shaped_obj.serialized.len() <= 384
            && shaped_obj.truncated_count > 0
    );
    assert!(JsonValue::parse(&shaped_obj.serialized).is_ok());
}
