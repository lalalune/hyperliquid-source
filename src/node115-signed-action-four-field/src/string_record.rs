use super::{field_str, field_u64, u256_hex, write_str, ContainerMode, HyperliquidChain};

/// Encode the nested action at 0x2bcbbf0 for the two string-backed bodies
/// 0x2410010 and 0x240ad50. The record begins at the native action word.
/// Resolve its string against a supplied snapshot, never a process pointer.
/// Preserve raw string bytes (no parsing of amounts, JSON or UTF-8).
/// Unsupported tags, invalid selectors and unavailable spans return None.
pub fn encode_string_record(
    prefix: &[u8],
    mode: ContainerMode,
    record: &[u8],
    snapshot_base: u64,
    snapshot: &[u8],
) -> Option<Vec<u8>> {
    let word = |at: usize| Some(u64::from_le_bytes(record.get(at..at + 8)?.try_into().ok()?));
    let (variant, key, to_perp, chain) = match word(0)? {
        0xbb => ("convertToMultiSigUser", "signers", None, *record.get(72)?),
        0xb9 => {
            let flag = *record.get(72)?;
            if flag > 1 {
                return None;
            }
            ("usdClassTransfer", "amount", Some(flag), *record.get(73)?)
        }
        _ => return None,
    };
    let chain = HyperliquidChain::from_byte(chain)?;
    let id = record[32..64].try_into().ok()?;
    let nonce = word(64)?;
    // Capacity at +8 is not the number of bytes serialized.
    let len = u32::try_from(word(24)?).ok()? as usize;
    let value = if len == 0 {
        &[][..]
    } else {
        let address = word(16)?;
        address.checked_add(len as u64)?;
        let start = usize::try_from(address.checked_sub(snapshot_base)?).ok()?;
        snapshot.get(start..)?.get(..len)?
    };

    let mut out = prefix.to_vec();
    let count = if to_perp.is_some() { 6 } else { 5 };
    match mode {
        ContainerMode::Map => {
            out.push(0x80 | count);
            write_str(&mut out, b"type");
        }
        ContainerMode::Array => out.push(0x90 | count),
    }
    write_str(&mut out, variant.as_bytes());
    field_str(&mut out, mode, "signatureChainId", &u256_hex(id));
    field_str(
        &mut out,
        mode,
        "hyperliquidChain",
        chain.as_str().as_bytes(),
    );
    field_str(&mut out, mode, key, value);
    if let Some(flag) = to_perp {
        if mode == ContainerMode::Map {
            write_str(&mut out, b"toPerp");
        }
        out.push(0xc2 | flag);
    }
    field_u64(&mut out, mode, "nonce", nonce);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_is_bounded_by_length_and_snapshot() {
        let mut r = [0; 73];
        r[0] = 0xbb;
        r[8] = 250;
        r[16] = 11;
        r[24] = 2;
        let encode = |r: &[u8]| encode_string_record(&[9], ContainerMode::Array, r, 10, b"!ab");
        assert_eq!(
            encode(&r).unwrap(),
            b"\x09\x95\xb5convertToMultiSigUser\xa30x0\xa5Local\xa2ab\x00"
        );
        r[24] = 3;
        assert!(encode(&r).is_none());
        r[16] = 9;
        r[24] = 1;
        assert!(encode(&r).is_none());
        r[16..24].fill(255);
        assert!(encode_string_record(&[], ContainerMode::Map, &r, u64::MAX, b"x").is_none());
        r[24] = 0;
        assert!(encode(&r).unwrap().ends_with(&[0xa0, 0]));
    }

    #[test]
    fn layouts_do_not_share_the_chain_offset() {
        let mut r = [0; 74];
        let encode = |r: &[u8]| encode_string_record(&[], ContainerMode::Array, r, 0, &[]);
        r[0] = 0xb9;
        for n in 0..74 {
            assert!(encode(&r[..n]).is_none());
        }
        r[73] = 3;
        for flag in [0, 1] {
            r[72] = flag;
            let bytes = encode(&r).unwrap();
            assert_eq!(bytes[0], 0x96);
            assert!(bytes.ends_with(&[0xa0, 0xc2 | flag, 0]));
            assert!(bytes.windows(7).any(|s| s == b"Mainnet"));
        }
        r[72] = 2;
        assert!(encode(&r).is_none());
        r[0] = 0xbb;
        assert!(encode(&r[..73]).unwrap().ends_with(b"Testnet\xa0\x00"));
        r[72] = 4;
        assert!(encode(&r).is_none());
        r[0] = 0xba;
        r[72] = 0;
        assert!(encode(&r).is_none());
    }

    #[test]
    fn string_marker_widths() {
        let mut r = [0; 73];
        r[0] = 0xbb;
        for (n, marker) in [
            (31usize, &[0xbf][..]),
            (32, &[0xd9, 32]),
            (255, &[0xd9, 255]),
            (256, &[0xda, 1, 0]),
            (65535, &[0xda, 255, 255]),
            (65536, &[0xdb, 0, 1, 0, 0]),
        ] {
            r[24..32].copy_from_slice(&(n as u64).to_le_bytes());
            let out = encode_string_record(&[], ContainerMode::Map, &r, 0, &vec![255; n]).unwrap();
            let start = out.windows(8).position(|w| w == b"\xa7signers").unwrap() + 8;
            assert!(out[start..].starts_with(marker));
            assert_eq!(&out[start + marker.len() + n..], b"\xa5nonce\x00");
        }
    }
}
