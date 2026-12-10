use alloy_primitives::hex;
use poi::poi::{PoiEventType, SignedPoiEvent};

pub use poi::artifacts::verify::{
    VerifyError, canonical_blocked_shield_message, canonical_poi_event_message,
    verify_blocked_shield,
};

/// Verifies `event` against `list_key`, admitting the historical Shield events that upstream
/// left unsigned. The indexer mirrors the upstream corpus as is, so it keeps the exemption
/// that `poi::artifacts::verify::verify_poi_event` now reserves for signed artifacts.
pub fn verify_poi_event(event: &SignedPoiEvent, list_key: &[u8; 32]) -> Result<(), VerifyError> {
    if event.event_type == PoiEventType::Shield && is_zero_signature(&event.signature) {
        return Ok(());
    }
    poi::artifacts::verify::verify_poi_event(event, list_key)
}

fn is_zero_signature(signature: &str) -> bool {
    hex::decode(signature.strip_prefix("0x").unwrap_or(signature))
        .is_ok_and(|bytes| bytes.len() == 64 && bytes.iter().all(|byte| *byte == 0))
}
