// RE-010 #3920. Project only the miss branch after selectors 0..2.
// The callback records allocator arguments without touching payload memory.
pub fn miss(words: &[u64; 5], mut release: impl FnMut(u64, u64, u32)) -> Option<(u8, u16)> {
    let selector = if words[0] >> 63 == 0 {
        5
    } else {
        words[0] ^ (1 << 63)
    };
    let cap = words[1];
    match selector {
        3 | 6 => {
            if cap != 0 {
                let stride = if selector == 3 { 16 } else { 1 };
                release(words[2], cap.wrapping_mul(stride), 0);
            }
        }
        4 => {
            if (cap as i64) > 0 {
                release(words[2], cap.wrapping_mul(4), 0);
            }
        }
        5 => {
            if words[0] != 0 {
                release(words[1], words[0].wrapping_mul(56), 0);
            }
            if words[3] != 0 && words[3] != 1 << 63 {
                release(words[4], words[3].wrapping_mul(32), 0);
            }
        }
        _ => return None,
    }
    Some((15, 0x36))
}

#[test]
fn only_supported_miss_arms() {
    for tag in [0, 1, 2, 7] {
        assert_eq!(
            miss(&[(1 << 63) | tag, 1, 2, 3, 4], |_, _, _| unreachable!()),
            None
        );
    }
}
