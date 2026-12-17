//! #115 0x4e079e0, the nested comparison for tag 95 selector 2.
//! Address words are opaque integers. This model never follows a pointer.

/// Nine qwords as stored at the call to 0x4e55ff0.
pub type State = [u64; 9];

fn prepare(header: &[u8; 32], left: bool, incoming_r11: u64) -> State {
    let [capacity, base, head, count] =
        core::array::from_fn(|i| u64::from_le_bytes(header[i * 8..][..8].try_into().unwrap()));
    if capacity == 1 << 63 {
        let present = u64::from(base != 0);
        let remaining = if base == 0 { 0 } else { count };
        return [present, 0, base, head, present, 0, base, head, remaining];
    }

    let start = if count == 0 {
        0
    } else if head >= capacity {
        head - capacity
    } else {
        head
    };
    let room = capacity.wrapping_sub(start);
    let end = start.wrapping_add(count.min(room));
    let overflow = count.saturating_sub(room);
    let address = |index: u64| base.wrapping_add(index.wrapping_mul(32));
    // The last stores capture different register values on the two sides.
    let last = if left && count == 0 {
        incoming_r11
    } else if left {
        room
    } else if overflow == 0 {
        end
    } else {
        count
    };
    [
        2,
        address(start),
        address(end),
        base,
        address(overflow),
        0,
        address(end),
        base,
        last,
    ]
}

/// Supply as the nested decision of tag95::equal, with the remaining
/// comparator provided by the caller. Unequal counts bypass construction.
/// The caller supplies entry R11 because the empty non-sentinel left
/// path spills that register unchanged at +64.
pub fn equal(
    left: &[u8; 32],
    right: &[u8; 32],
    incoming_r11: u64,
    compare: impl FnOnce(&State, &State) -> bool,
) -> bool {
    left[24..] == right[24..]
        && compare(
            &prepare(left, true, incoming_r11),
            &prepare(right, false, incoming_r11),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(words: [u64; 4]) -> [u8; 32] {
        words
            .map(u64::to_le_bytes)
            .as_flattened()
            .try_into()
            .unwrap()
    }

    #[test]
    fn empty_left_preserves_entry_word() {
        let a = header([12, 64, 7, 0]);
        assert!(equal(&a, &a, 123, |x, y| x[8] == 123 && y[8] == 0));
    }

    #[test]
    fn composed_count_guard() {
        let a = header([7, 128, 5, 3]);
        let b = header([1 << 63, 0, 0, 4]);
        assert!(!crate::tag95::equal(&a, &b, |x, y| {
            equal(x, y, 0, |_, _| panic!())
        }));
    }

    #[test]
    fn wrapped_pair_preserves_distinct_last_stores() {
        let a = header([7, 128, 5, 3]);
        assert!(equal(&a, &a, 0, |x, y| {
            *x == [2, 288, 352, 128, 160, 0, 352, 128, 2]
                && *y == [2, 288, 352, 128, 160, 0, 352, 128, 3]
        }));
    }
}
