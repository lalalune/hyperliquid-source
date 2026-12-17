//! Standalone adapter for the pinned node115-fee-rate-map-codec library.
//! The caller supplies the bytes after the cached marker.
use node115_fee_rate_map_codec::{
    decode_prefix, CacheState, DecodeError, DecodeOutcome, Observation,
};

/// Resume after a normalized MessagePack marker was cached by a lookahead.
/// Only bytes taken from `remaining` are counted. The cache is cleared even
/// on a decoding error. Depth and outcomes follow [decode_prefix].
///
/// Fixed families use a category and payload (integer byte or length).
/// Standalone categories 0xc0..=0xdf ignore the payload. Returns `None` for
/// pairs outside the wire-derived domain, including the fresh sentinel 1.
/// This is a host precondition check, not a native malformed-state outcome.
pub fn decode_cached_prefix(
    category: u8,
    payload: u8,
    remaining: &[u8],
    depth: u16,
) -> Option<Observation> {
    let marker = match category {
        0 if payload <= 0x7f => payload,
        0x80 | 0x90 if payload <= 15 => category | payload,
        0xa0 if payload <= 31 => category | payload,
        0xc0..=0xdf => category,
        0xe0 if payload >= 0xe0 => payload,
        _ => return None,
    };
    // Only binary and string visitors can consume unbounded payloads.
    // Read their length directly so a large suffix never requires a copy.
    let header = match marker {
        0xa0..=0xbf => Some(0),
        0xc4..=0xc6 => Some(1 << (marker - 0xc4)),
        0xd9..=0xdb => Some(1 << (marker - 0xd9)),
        _ => None,
    };
    if let Some(width) = header {
        if remaining.len() >= width {
            let length = if width == 0 {
                usize::from(payload)
            } else {
                remaining[..width]
                    .iter()
                    .fold(0usize, |n, &b| (n << 8) | usize::from(b))
            };
            let mut result = Observation {
                outcome: DecodeOutcome::Error(DecodeError::PayloadTooShort),
                consumed: width,
                depth_after: depth,
                cache: CacheState::Fresh,
            };
            if let Some(bytes) = remaining[width..].get(..length) {
                result.consumed += length;
                result.outcome = if (0xc4..=0xc6).contains(&marker) {
                    if length < 4 {
                        DecodeOutcome::Error(DecodeError::InvalidLength(length as u8))
                    } else {
                        DecodeOutcome::Value(core::array::from_fn(|i| {
                            f64::from(bytes[i]).to_bits()
                        }))
                    }
                } else if core::str::from_utf8(bytes).is_ok() {
                    DecodeOutcome::Error(DecodeError::InvalidType)
                } else {
                    DecodeOutcome::Error(DecodeError::InvalidUtf8)
                };
            }
            return Some(result);
        }
    }

    // All other paths inspect at most an array32 header and four 9-byte
    // numbers. A fifth element is never consulted, even for excess counts.
    let mut wire = [marker; 1 + 4 + 4 * 9];
    let n = remaining.len().min(wire.len() - 1);
    wire[1..1 + n].copy_from_slice(&remaining[..n]);
    let mut result = decode_prefix(&wire[..1 + n], depth);
    result.consumed -= 1;
    Some(result)
}
