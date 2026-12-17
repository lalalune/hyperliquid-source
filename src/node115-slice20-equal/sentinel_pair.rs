//! Sentinel range comparisons in the #115 tracker. Logical fields, no target ABI.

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

/// Equal tags 4, 74 and 121 compare only one optional range.
pub fn single(a: Range<'_>, b: Range<'_>) -> bool {
    a.value() == b.value()
}

/// Equal tag 84 also compares qwords at +32 and +40, even on absence.
pub fn tag84(a: &(Range<'_>, [u64; 2]), b: &(Range<'_>, [u64; 2])) -> bool {
    single(a.0, b.0) && a.1 == b.1
}

/// Both ranges must agree independently, including presence.
pub fn tag116(a: &[Range<'_>; 2], b: &[Range<'_>; 2]) -> bool {
    single(a[0], b[0]) && single(a[1], b[1])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag84_checks_tail_after_absence() {
        let absent = Range {
            marker: 1 << 63,
            bytes: b"",
        };
        assert!(single(absent, absent));
        for tail in [[1, 0], [0, 1]] {
            assert!(!tag84(&(absent, [0, 0]), &(absent, tail)));
        }
    }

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
