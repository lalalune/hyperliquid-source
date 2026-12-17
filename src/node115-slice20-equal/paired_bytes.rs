//! Two byte-range arms in the #115 tracker. Offsets are record-relative.
//! These compare byte counts, unlike the tag 56 counts of 20-byte items.

#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    /// Pointer and length at 0x10 and 0x18.
    pub first: &'a [u8],
    /// Pointer and length at 0x28 and 0x30.
    pub second: &'a [u8],
    /// Initialized fixture bytes starting at 0x38. For tag 54, supply
    /// arbitrary values for the last two bytes without reading padding.
    pub tail: [u8; 8],
}

/// For identical raw tags, Some(true) selects the search continuation.
/// The struct models logical data only, without the target memory layout.
pub fn compare(tag: u64, a: &Payload<'_>, b: &Payload<'_>) -> Option<bool> {
    let prefix_matches = match tag {
        54 => a.tail[5] == b.tail[5],
        62 => a.tail == b.tail,
        _ => return None,
    };
    Some(
        prefix_matches
            && a.first == b.first
            && a.second == b.second
            && (tag == 62 || a.tail[..5] == b.tail[..5]),
    )
}

#[cfg(test)]
mod tests {
    use super::{Payload, compare};

    #[test]
    fn tail_widths_and_range_boundaries() {
        let a = Payload {
            first: b"abc",
            second: b"\0d",
            tail: [0; 8],
        };
        let mut b = a;
        b.tail[6] = 1;
        assert_eq!(compare(54, &a, &b), Some(true));
        assert_eq!(compare(62, &a, &b), Some(false));
        b.first = b"ab";
        b.second = b"c\0d";
        assert_eq!(compare(54, &a, &b), Some(false));
        assert_eq!(compare(56, &a, &a), None);
    }
}
