//! Successful middle three fields of the schema writer at 0x2bc1520.
use super::{Encoded, Mode};

/// Supply the already resolved schema bytes, not the enclosing metadata.
/// Returns a fragment without a collection header or the surrounding fields.
/// The optional fields follow the machine branch for any tag byte. Only
/// tags zero and one are assumed to represent valid native options.
pub fn encode_schema_addresses(schema: &[u8], mode: Mode) -> Option<Encoded> {
    let mut out = Encoded {
        bytes: [0; 192],
        len: 0,
    };
    // Three str8 values of 44 bytes plus 38 bytes for keys and markers.
    for (name, offset) in [
        (&b"deployer"[..], 0x70),
        (&b"oracle_updater"[..], 0x85),
        (&b"fee_recipient"[..], 0x9a),
    ] {
        if mode == Mode::Map {
            out.string(name);
        }
        if offset != 0x70 && *schema.get(offset - 1)? != 1 {
            out.append(&[0xc0]);
            continue;
        }
        let address = schema.get(offset..offset + 20)?;
        write_address(&mut out, address.try_into().ok()?);
    }
    Some(out)
}

pub(super) fn write_address(out: &mut Encoded, address: &[u8; 20]) {
    let mut text = [0; 42];
    text[..2].copy_from_slice(b"0x");
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (&byte, pair) in address.iter().zip(text[2..].chunks_exact_mut(2)) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 15)];
    }
    out.string(&text);
}
