//! Noop native field adapter for node #115. Include alongside node115-noop-preimage.
#![forbid(unsafe_code)]

use node115_noop_preimage::{inner_digest, preimage, Preimage};

/// Read the suffix fields from the little-endian record passed in RCX to
/// 0x36aa9a0, assuming the separate action argument is Noop. Only require
/// bytes actually read on the selected path. A truncated read returns None.
///
/// This models machine comparisons, including for synthetic noncanonical
/// tags. It does not validate a Rust enum or parse network input.
pub fn native_preimage(record: &[u8]) -> Option<Preimage> {
    let nonce = u64::from_le_bytes(record.get(16..24)?.try_into().ok()?);
    let vault = match record.get(24)? {
        1 => Some(record.get(25..45)?.try_into().ok()?),
        _ => None,
    };
    let expiry = match u32::from_le_bytes(record.get(..4)?.try_into().ok()?) {
        1 => Some(u64::from_le_bytes(record.get(8..16)?.try_into().ok()?)),
        _ => None,
    };
    Some(preimage(nonce, vault, expiry))
}

/// Owned projection of the one-byte string, digest and trailing integer
/// at result offsets 0, 24 and 56. No native pointers or allocation metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentFields {
    pub source: u8,
    pub connection_id: [u8; 32],
    pub chain_id: u64,
}

/// The source selector uses only the low byte of the incoming EDX.
/// It never enters the inner digest.
pub fn agent_fields(input: &Preimage, selector: u32) -> AgentFields {
    AgentFields {
        source: if selector as u8 == 3 { b'a' } else { b'b' },
        connection_id: inner_digest(input),
        chain_id: 1337,
    }
}
