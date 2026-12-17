//! DelayedAction at 0x2755c50, restricted to supported nested records.
use super::{
    encode_body, encode_string_record, field_str, field_u64, hex_digit, string_record::address_hex,
    write_str, write_u64, ContainerMode, FourFieldAction,
};

/// Serialize one supported native action, preserving the caller's output prefix.
/// The full tag word is required. Only initialized fields need to be supplied.
/// Snapshot bounds and selector checks are adapter policy.
pub fn encode_action_record(
    prefix: &[u8],
    mode: ContainerMode,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    let word = |at: usize| Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?));
    let tag = word(0)?;
    let name: &[u8] = match tag {
        0x86 => b"noop",
        0x8b => b"claimRewards",
        0x98 => b"scheduleCancel",
        0xa9 => {
            // 0x29ab270 emits the trailing asset before the leading TWAP id.
            let asset = u32::from_le_bytes(record.get(16..20)?.try_into().ok()?);
            let mut out = prefix.to_vec();
            out.push(if mode == ContainerMode::Map {
                0x83
            } else {
                0x93
            });
            field_str(&mut out, mode, "type", b"twapCancel");
            field_u64(&mut out, mode, "a", asset.into());
            field_u64(&mut out, mode, "t", word(8)?);
            return Some(out);
        }
        0xc6 => b"reassessFees",
        0xce => b"agentEnableDexAbstraction",
        _ => {
            return match FourFieldAction::from_record(record) {
                Some(action) => Some(encode_body(prefix, mode, action)),
                None => encode_string_record(prefix, mode, record, snapshot_base, snapshot),
            }
        }
    };
    // 0x290b200 omits the entire time field for None.
    let time = if tag == 0x98 {
        match word(8)? {
            0 => None,
            1 => Some(word(16)?),
            _ => return None,
        }
    } else {
        None
    };
    // Only the three unit variants share the unconditional map at 0x2610920.
    let map = mode == ContainerMode::Map || matches!(tag, 0x86 | 0x8b | 0xce);
    let mut out = prefix.to_vec();
    out.push(if map { 0x81 } else { 0x91 } + u8::from(time.is_some()));
    if map {
        write_str(&mut out, b"type");
    }
    write_str(&mut out, name);
    if let Some(value) = time {
        field_u64(&mut out, mode, "time", value);
    }
    Some(out)
}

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
    out = encode_action_record(&out, mode, inner, snapshot_base, snapshot)?;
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
    fn twap_cancel_uses_only_twenty_bytes_and_keeps_the_high_id_bits() {
        let mut r = [0xff; 24];
        r[..8].copy_from_slice(&0xa9u64.to_le_bytes());
        r[8..16].copy_from_slice(&(1u64 << 32).to_le_bytes());
        r[16..20].copy_from_slice(&128u32.to_le_bytes());
        let encode = |end| encode_action_record(&[1], ContainerMode::Map, &r[..end], 0, &[]);
        for end in 0..20 {
            assert!(encode(end).is_none());
        }
        assert_eq!(encode(20), encode(24));
        assert_eq!(
            encode(20).unwrap(),
            b"\x01\x83\xa4type\xaatwapCancel\xa1a\xcc\x80\xa1t\xcf\0\0\0\x01\0\0\0\0"
        );
    }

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

    #[test]
    fn unit_and_empty_struct_have_distinct_tuple_forms() {
        let body = |tag: u64| {
            encode_action_record(&[], ContainerMode::Array, &tag.to_le_bytes(), 0, &[]).unwrap()
        };
        assert_eq!(body(0x86), b"\x81\xa4type\xa4noop");
        assert_eq!(body(0xc6), b"\x91\xacreassessFees");
    }

    #[test]
    fn schedule_time_absent_and_zero() {
        let mut r = [0; 24];
        r[0] = 0x98;
        let encode = |data: &[u8]| encode_action_record(&[], ContainerMode::Array, data, 0, &[]);
        assert_eq!(encode(&r[..16]).unwrap(), b"\x91\xaescheduleCancel");
        r[8] = 1;
        for size in 0..24 {
            assert!(encode(&r[..size]).is_none());
        }
        assert_eq!(encode(&r).unwrap(), b"\x92\xaescheduleCancel\0");
        r[15] = 1;
        assert!(encode(&r).is_none());
    }
}
