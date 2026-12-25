//! The first mandatory Hip3 field at the call from 0x2bc20f7.
use super::{Encoded, Mode};

/// Encode the six unsigned limits from a Linux x86-64 metadata prefix.
/// Main has no limits field. A short prefix also returns None. No other
/// fields are validated, and no native pointers are followed.
pub fn encode_limits_from_metadata(bytes: &[u8], mode: Mode) -> Option<Encoded> {
    if bytes.get(..8)? == (1u64 << 63).to_le_bytes() {
        return None;
    }
    let limits = bytes.get(0xf8..0x128)?;
    // Native qword indices in wire order. The first native word is fifth.
    const FIELDS: [(&[u8], usize); 6] = [
        (b"total_oi_cap2", 1),
        (b"oi_sz_cap_per_perp", 2),
        (b"max_transfer_ntl2", 3),
        (b"max_under_initial_margin_transfer_ntl2", 4),
        (b"daily_px_range", 0),
        (b"max_n_users_with_positions", 5),
    ];
    // At most 1 header + 126 key bytes + 7 key marker/length bytes
    // + 6 * 9 value bytes = 188 bytes.
    let mut out = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    let map = mode == Mode::Map;
    out.append(&[if map { 0x86 } else { 0x96 }]);
    for (name, index) in FIELDS {
        if map {
            out.string(name);
        }
        let start = index * 8;
        out.unsigned(u64::from_le_bytes(
            limits[start..start + 8].try_into().ok()?,
        ));
    }
    Some(out)
}
