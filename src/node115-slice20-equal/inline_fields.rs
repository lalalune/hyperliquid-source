//! Inline payload comparisons in #115 tracker FDE 0x5378220.

/// Compare records already known to have the same raw tag. Each payload
/// starts at record offset 8 and supplies the first 21 bytes as initialized
/// offline data. Do not materialize uninitialized Rust padding as bytes.
/// Some(true) continues at 0x53786c0, Some(false) at 0x5379d60.
/// None leaves pointer-backed, nested or otherwise unresolved arms to the
/// caller. In particular, raw 97 is outside the proven inner table domain.
pub fn compare(tag: u64, left: &[u8; 21], right: &[u8; 21]) -> Option<bool> {
    let width = match tag {
        38 | 60 | 99 => 0,
        2
        | 6..=8
        | 11
        | 12
        | 29
        | 43
        | 49
        | 67
        | 73
        | 77
        | 78
        | 82
        | 83
        | 89
        | 93
        | 94
        | 96
        | 98
        | 102
        | 103
        | 111
        | 123
        | 131
        | 132 => 1,
        69 => 5,
        13..=15 | 17 | 21 | 24 | 31 | 33 | 35 | 51 | 64..=66 | 70 | 71 | 79 | 80 | 108 | 128 => 8,
        19 | 75 | 81 | 125 => 9,
        92 => 10,
        63 => 20,
        45 | 47 | 48 | 57 | 68 | 76 => 21,
        // Only presence and the second word participate. The seven
        // intervening bytes are ignored even when both values are present.
        61 | 127 => {
            return Some(match (left[0], right[0]) {
                (0, 0) => true,
                (0, _) | (_, 0) => false,
                _ => left[8..16] == right[8..16],
            });
        }
        // Full-word equality, but only the low dword selects the extension.
        124 | 126 if left[..4] == 3u32.to_le_bytes() => 16,
        124 | 126 => 8,
        130 if left[..8] == [0; 8] => 8,
        130 => 16,
        _ => return None,
    };
    Some(left[..width] == right[..width])
}

#[cfg(test)]
mod tests {
    use super::compare;

    #[test]
    fn conditional_words_and_ignored_bytes() {
        let mut a = [0; 21];
        let mut b = a;
        b[15] = 1;
        for tag in [61, 127, 130, 124, 126] {
            assert_eq!(compare(tag, &a, &b), Some(true));
        }
        a[0] = 3;
        a[7] = 1;
        b[..8].copy_from_slice(&a[..8]);
        for tag in [61, 127, 130, 124, 126] {
            assert_eq!(compare(tag, &a, &b), Some(false));
        }
        b[15] = 0;
        b[0] = 1;
        b[7] = 0;
        for tag in [61, 127] {
            assert_eq!(compare(tag, &a, &b), Some(true));
            assert_eq!(compare(tag, &a, &[0; 21]), Some(false));
        }
        for tag in [124, 126, 130] {
            assert_eq!(compare(tag, &a, &b), Some(false));
        }
    }

    #[test]
    fn dispatch_boundaries() {
        let a = [0; 21];
        let b = [0xff; 21];
        for tag in [0, 1, 3, 20, 56, 97, 133, 134, u64::MAX] {
            assert_eq!(compare(tag, &a, &b), None);
        }
        for tag in [2, 19, 21, 132] {
            assert_eq!(compare(tag, &a, &b), Some(false));
        }
        assert_eq!(compare(38, &a, &b), Some(true));
    }
}
