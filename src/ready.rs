//! Mem-Harness readiness contract (`velum ready [--json]`).

use crate::velum_core::json::JsonValue;

/// Returns the canonical readiness JSON object for Velum.
pub fn ready_json() -> JsonValue {
    JsonValue::object(vec![
        ("ready", JsonValue::Bool(true)),
        ("tool", JsonValue::Str("velum".to_string())),
        (
            "version",
            JsonValue::Str(env!("CARGO_PKG_VERSION").to_string()),
        ),
        ("store", JsonValue::Str("stateless".to_string())),
    ])
}

/// Returns a concise human-readable readiness line.
pub fn ready_text() -> String {
    format!(
        "ready: true (tool=velum version={} store=stateless)",
        env!("CARGO_PKG_VERSION")
    )
}
