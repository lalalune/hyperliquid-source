//! Matching tag 95 in the #115 tracker. Inputs begin at record +8.
//! Only the first 32 bytes are needed for dispatch and the helper header.

fn selector(bytes: &[u8; 32]) -> u64 {
    let word = u64::from_le_bytes(bytes[..8].try_into().unwrap());
    const HIGH: u64 = 1 << 63;
    word.checked_sub(HIGH + 1).unwrap_or(2)
}

/// Decide whether to take the 0x53786c0 edge. The callback supplies
/// the decision of 0x4e079e0 on the original pair, including both words.
pub fn equal(
    left: &[u8; 32],
    right: &[u8; 32],
    nested: impl FnOnce(&[u8; 32], &[u8; 32]) -> bool,
) -> bool {
    let kind = selector(left);
    if kind != selector(right) {
        return false;
    }
    match kind {
        0 => left[8..28] == right[8..28],
        1 | 5 => left[8] == right[8],
        2 => nested(left, right),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_headers_can_share_callback() {
        let left = [0; 32];
        let mut right = left;
        right[..8].copy_from_slice(&((1u64 << 63) + 3).to_le_bytes());
        assert!(equal(&left, &right, |a, b| a == &left && b == &right));
        assert!(!equal(&left, &right, |_, _| false));
        right[0] = 4;
        assert!(!equal(&left, &right, |_, _| panic!()));
    }

    #[test]
    fn large_selectors_preserve_full_width() {
        let mut a = [0; 32];
        let mut b = [255; 32];
        a[..8].fill(255);
        assert!(equal(&a, &b, |_, _| panic!()));
        b[6] ^= 1;
        assert!(!equal(&a, &b, |_, _| panic!()));
    }
}
