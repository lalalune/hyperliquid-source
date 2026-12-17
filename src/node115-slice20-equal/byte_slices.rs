//! Byte-backed equality arms of the #115 tracker at 0x5378220.
//! A match continues at 0x53786c0. A mismatch exits to 0x5379d60.

/// For identical raw tags, compare the single byte range at record
/// +0x10 (pointer), +0x18 (length). Unknown arms return None.
/// Only initialized, valid slices are modeled. Embedded zeros are data.
pub fn compare(tag: u64, left: &[u8], right: &[u8]) -> Option<bool> {
    match tag {
        9 | 20 | 23 | 25 | 44 | 101 | 105 | 115 | 117 | 118 => Some(left == right),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::compare;

    #[test]
    fn inner_and_outer_byte_ranges() {
        for tag in [9, 20, 118] {
            assert_eq!(compare(tag, &[], &[]), Some(true));
            assert_eq!(compare(tag, b"a\0b", b"a\0c"), Some(false));
            assert_eq!(compare(tag, b"a", b"a\0"), Some(false));
        }
        assert_eq!(compare(97, &[], &[]), None);
    }
}
