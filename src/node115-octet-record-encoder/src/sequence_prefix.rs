use node115_octet_record_encoder::Record;

/// Project the immediate record prefix of a 0x178-byte sequence element
/// (node #115, 0x581dc30 and 0x581d360). Input is an initialized little-endian
/// layout snapshot, never wire bytes. Returns (wire tag, following record).
/// Other arms and out-of-table selectors have no supported projection.
/// No pointers are followed and the remaining fields are not serialized.
pub fn sequence_prefix(element: &[u8; 0x178]) -> Option<(u8, Record)> {
    let word = |offset: usize| u64::from_le_bytes(element[offset..offset + 8].try_into().unwrap());
    let (tag, start) = match word(0) {
        0..=0x7fff_ffff_ffff_ffff => (0, 0x130),
        0x8000_0000_0000_0001 => (2, 0x68),
        0x8000_0000_0000_0002 => (3, 0xa0),
        0x8000_0000_0000_0004 => (5, 0xb0),
        0x8000_0000_0000_0005 => (6, 8),
        _ => return None,
    };
    let words = core::array::from_fn(|i| word(start + 8 * i));
    let trailer = element[start + 64];
    Some((tag, Record { words, trailer }))
}
