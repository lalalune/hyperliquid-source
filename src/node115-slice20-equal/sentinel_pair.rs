//! Equal tag 116 in the #115 tracker. Logical fields, no target ABI.

/// Marker, pointer and length at +8/+16/+24 or +32/+40/+48.
/// Supply an empty placeholder for absent data without reading its slots.
#[derive(Clone, Copy, Debug)]
pub struct Range<'a> {
    pub marker: u64,
    pub bytes: &'a [u8],
}

impl<'a> Range<'a> {
    fn value(self) -> Option<&'a [u8]> {
        (self.marker != 1 << 63).then_some(self.bytes)
    }
}

/// Both ranges must agree independently, including presence.
pub fn tag116(a: &[Range<'_>; 2], b: &[Range<'_>; 2]) -> bool {
    a[0].value() == b[0].value() && a[1].value() == b[1].value()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_slots_are_ignored_but_present_empty_is_distinct() {
        let absent = Range {
            marker: 1 << 63,
            bytes: b"x",
        };
        let empty = Range {
            marker: 0,
            bytes: b"",
        };
        let other = Range {
            bytes: b"y",
            ..absent
        };
        assert!(tag116(&[absent, empty], &[other, empty]));
        assert!(!tag116(&[empty, absent], &[empty, empty]));
        assert!(!tag116(&[empty, absent], &[absent, empty]));
    }
}
