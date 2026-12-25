//! Mem-Harness readiness contract (`velum ready [--json]`).

use crate::velum_core::health::{HealthState, ReadyEnvelope};
use crate::velum_core::json::JsonValue;

/// Constructs the canonical `ReadyEnvelope` for Velum.
pub fn ready_envelope() -> ReadyEnvelope {
    ReadyEnvelope::new(
        "velum",
        env!("CARGO_PKG_VERSION"),
        HealthState::Ready,
        "stateless core ready",
    )
}

/// Returns the canonical readiness JSON object for Velum, including all
/// `ReadyEnvelope` fields plus `store: "stateless"`.
pub fn ready_json() -> JsonValue {
    let mut fields = match ready_envelope().to_json() {
        JsonValue::Object(entries) => entries,
        _ => Vec::new(),
    };
    fields.push(("store".to_string(), JsonValue::Str("stateless".to_string())));
    JsonValue::Object(fields)
}

/// Returns a concise human-readable readiness line.
pub fn ready_text() -> String {
    format!("{} [store=stateless]", ready_envelope().to_compact_line())
}
