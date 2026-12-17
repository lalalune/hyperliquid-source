//! DelayedAction at 0x2755c50, restricted to supported nested records.
use super::{
    encode_body, encode_string_record, field_str, field_u64, hex_digit, string_record::address_hex,
    write_str, write_u64, ContainerMode, FourFieldAction,
};

/// Serialize a native delayed record with pointers resolved against a snapshot.
/// The Evm broadcaster needs 326 initialized bytes, Broadcaster needs 314.
/// Invalid selectors and unsupported inner actions return None.
pub fn encode_delayed_record(
    mode: ContainerMode,
    human_readable: bool,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    let actor = *record.get(0x125)?;
    let front = record[0x124];
    let word = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap());
    // Both writers compare a dword. Bytes 4..8 are padding.
    let present = u32::from_le_bytes(record[..4].try_into().ok()?);
    if present > 1 || front > 1 || actor > 1 {
        return None;
    }
    let data = record.get(0x126..if actor == 0 { 326 } else { 314 })?;
    let map = mode == ContainerMode::Map;
    let mut out = vec![if map { 0x86 } else { 0x96 }];
    field_str(
        &mut out,
        mode,
        "user",
        &address_hex(record[0x110..0x124].try_into().ok()?),
    );
    if map {
        write_str(&mut out, b"action");
    }
    let inner = &record[0x10..0x100];
    out = match FourFieldAction::from_record(inner) {
        Some(action) => encode_body(&out, mode, action),
        None => encode_string_record(&out, mode, inner, snapshot_base, snapshot)?,
    };
    if map {
        write_str(&mut out, b"id");
    }
    out.push(if map { 0x82 } else { 0x92 });
    field_u64(&mut out, mode, "height", word(0x100));
    field_u64(&mut out, mode, "tx_index", word(0x108));
    if map {
        write_str(&mut out, b"is_frontend");
    }
    out.push(0xc2 | front);
    if map {
        write_str(&mut out, b"expires_after");
    }
    if present == 1 {
        write_u64(&mut out, word(8));
    } else {
        out.push(0xc0);
    }
    if map {
        write_str(&mut out, b"broadcaster");
    }
    // The enum keeps its single-entry map even in tuple mode.
    out.push(0x81);
    if actor == 1 {
        write_str(&mut out, b"Broadcaster");
        write_str(&mut out, &address_hex(data.try_into().ok()?));
    } else {
        write_str(&mut out, b"Evm");
        if human_readable {
            let mut text = [0; 66];
            text[..2].copy_from_slice(b"0x");
            for (pair, byte) in text[2..].chunks_exact_mut(2).zip(data) {
                pair[0] = hex_digit(byte >> 4);
                pair[1] = hex_digit(byte & 15);
            }
            write_str(&mut out, &text);
        } else {
            out.extend_from_slice(&[0xc4, 32]);
            out.extend_from_slice(data);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broadcaster_selects_extent_and_expiry_ignores_padding() {
        let mut r = [0; 328];
        r[16] = 0xc3;
        let encode = |r: &[u8]| encode_delayed_record(ContainerMode::Array, false, r, 0, &[]);
        for (actor, end) in [(0, 326), (1, 314)] {
            r[293] = actor;
            for size in 0..end {
                assert_eq!(encode(&r[..size]), None);
            }
            for present in [0, 1] {
                r[0] = present;
                r[4..8].fill(0);
                let canonical = encode(&r).unwrap();
                r[4..8].fill(255);
                assert_eq!(encode(&r[..end]).unwrap(), canonical);
                r[1] = 1;
                assert!(encode(&r).is_none());
                r[1] = 0;
            }
        }
    }

    #[test]
    fn nested_send_asset_requires_its_own_snapshot() {
        let mut r = [0; 326];
        r[16] = 0xcb;
        r[16 + 16 + 4 * 24] = 42;
        r[16 + 24 + 4 * 24] = 3;
        let encode = |pool: &[u8]| encode_delayed_record(ContainerMode::Map, true, &r, 42, pool);
        assert!(encode(b"01").is_none());
        let out = encode(b"010").unwrap();
        let amount = b"\xa6amount\xa3010";
        assert!(out.windows(amount.len()).any(|w| w == amount));
    }
}
