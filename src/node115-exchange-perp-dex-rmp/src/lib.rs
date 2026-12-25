#![forbid(unsafe_code)]
//! Static projection of the final field of a #115 running_heap entry.
//! RE-004, ELF VA 0x38cb114..0x38cb145. The other 32 bytes are opaque.

/// Write only the final key/value (or just the value in positional mode).
/// The caller supplies one synthetic x86-64 record in native byte order.
/// No container header, pointer following or heap ordering is implied.
pub fn append_twap_id(out: &mut Vec<u8>, entry: &[u8; 40], named: bool) {
    if named {
        out.extend_from_slice(b"\xa7twap_id");
    }
    let id = u64::from_le_bytes(entry[..8].try_into().unwrap());
    let (tag, width) = match id {
        0..=127 => {
            out.push(id as u8);
            return;
        }
        128..=255 => (0xcc, 1),
        256..=65535 => (0xcd, 2),
        65536..=0xffff_ffff => (0xce, 4),
        _ => (0xcf, 8),
    };
    out.push(tag);
    out.extend_from_slice(&id.to_be_bytes()[8 - width..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_boundaries() {
        let cases: &[(u64, &[u8])] = &[
            (0, &[0]),
            (127, &[127]),
            (128, &[0xcc, 128]),
            (255, &[0xcc, 255]),
            (256, &[0xcd, 1, 0]),
            (65535, &[0xcd, 255, 255]),
            (65536, &[0xce, 0, 1, 0, 0]),
            (0xffff_ffff, &[0xce, 255, 255, 255, 255]),
            (1 << 32, &[0xcf, 0, 0, 0, 1, 0, 0, 0, 0]),
            (0x8102030405060708, &[0xcf, 129, 2, 3, 4, 5, 6, 7, 8]),
            (u64::MAX, &[0xcf, 255, 255, 255, 255, 255, 255, 255, 255]),
        ];
        for &(id, value) in cases {
            for named in [false, true] {
                let mut entry = [0xa5; 40];
                entry[..8].copy_from_slice(&id.to_le_bytes());
                let mut actual = vec![0x42];
                append_twap_id(&mut actual, &entry, named);
                let prefix: &[u8] = if named { b"\x42\xa7twap_id" } else { b"\x42" };
                assert_eq!(actual, [prefix, value].concat());
                println!("{id:#x} named={named} {actual:02x?}");
            }
        }
    }
}
