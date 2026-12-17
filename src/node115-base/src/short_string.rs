//! Little-endian keys for node #115 short strings.
//!
//! The caller at 0x1546abe limits the inline path by byte length.
//! The fold itself checks numeric overflow and can accept a longer
//! input when all excess high bytes are zero.

/// Largest input admitted by the caller without interning.
pub const MAX_INLINE_LEN: usize = 16;

/// Return the inline key, or None when the caller must intern the name.
pub fn try_pack_short_string(s: &str) -> Option<u128> {
    let bytes = s.as_bytes();
    if bytes.len() > MAX_INLINE_LEN {
        return None;
    }
    Some(short_string_pack_rec(bytes, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_limit_counts_utf8_bytes_even_when_high_bytes_are_zero() {
        let full = "é".repeat(8);
        let key = u128::from_le_bytes(full.as_bytes().try_into().unwrap());
        assert_eq!(try_pack_short_string(&full), Some(key));
        let longer = full + "\0";
        assert_eq!(try_pack_short_string(&longer), None);
        assert_eq!(short_string_pack_rec(longer.as_bytes(), 0), key);
    }

    #[test]
    fn index_selects_the_low_byte_of_the_suffix() {
        assert_eq!(short_string_pack_rec(b"xAB", 1), 0x4241);
        assert_eq!(short_string_pack_rec(b"xAB", 3), 0);
        assert_eq!(short_string_pack_rec(&[255; 17], 1), u128::MAX);
    }
}

/// Fold the suffix at `i` into a little-endian integer (#115 0x15472b0).
///
/// # Panics
/// Indexing past the end fails before recursion. With overflow checks
/// enabled, any nonzero byte beyond the low 16 causes a multiply panic.
/// Keep the two diagnostics at base/src/short_string.rs:52:9 and :52:28.
#[inline(never)]
pub fn short_string_pack_rec(bytes: &[u8], i: usize) -> u128 {
    if i == bytes.len() {
        0
    } else {
        bytes[i] as u128 + short_string_pack_rec(bytes, i + 1) * 256
    }
}
