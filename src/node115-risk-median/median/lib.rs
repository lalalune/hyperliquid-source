//! Independently authored (MIT) median of node #115 0x452aec0, used by the oracle price
//! computation 0x38b97a0 and six other callers. See
//! research/work-items/RE-007-i3916-risk-median-rebuild/README.md. The function name is an
//! inference. It must live in a library crate: #115 reaches the stable-sort instance through a
//! GOT slot, which rustc emits for a PIE when the median and the sort are not in the binary
//! crate (in the binary crate the call is direct and the body one byte shorter).

/// Sorts a copy (stable sort), returns 0 for an empty slice, the middle element for an odd
/// length and the overflow-free floor midpoint of the middle pair for an even length.
pub fn median(xs: &[u64]) -> u64 {
    let mut v = xs.to_vec();
    v.sort_by(Ord::cmp);
    let n = v.len();
    if n == 0 {
        return 0;
    }
    if n % 2 == 1 {
        v[n / 2]
    } else {
        let b = v[n / 2];
        match v.get(n / 2 - 1) {
            Some(&a) => a.midpoint(b),
            None => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::median;

    #[test]
    fn empty_is_zero() {
        assert_eq!(median(&[]), 0);
    }

    #[test]
    fn odd_takes_middle_of_sorted_copy() {
        assert_eq!(median(&[9, 1, 5]), 5);
        assert_eq!(median(&[7]), 7);
        assert_eq!(median(&[3, 3, 1, 2, 9]), 3);
    }

    #[test]
    fn even_floor_midpoint_without_overflow() {
        assert_eq!(median(&[4, 1]), 2);
        assert_eq!(median(&[1, 2, 3, 4]), 2);
        assert_eq!(median(&[u64::MAX, u64::MAX - 1]), u64::MAX - 1);
        assert_eq!(median(&[u64::MAX, u64::MAX]), u64::MAX);
    }

    #[test]
    fn input_is_not_modified() {
        let xs = [5, 4, 3];
        assert_eq!(median(&xs), 4);
        assert_eq!(xs, [5, 4, 3]);
    }
}
