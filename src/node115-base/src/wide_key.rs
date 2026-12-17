//! Unsigned integer key with four little-endian limbs for sorted ring rows.

use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key(pub [u64; 4]);

impl Ord for Key {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Subtract from low to high. A zero difference takes precedence
        // over the borrow, which distinguishes the two unequal cases.
        let mut difference = 0;
        let mut borrow = 0;
        for i in 0..4 {
            #[cfg(target_arch = "x86_64")]
            {
                let mut limb = 0;
                borrow =
                    std::arch::x86_64::_subborrow_u64(borrow, self.0[i], other.0[i], &mut limb);
                difference |= limb;
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let (limb, next) = self.0[i].borrowing_sub(other.0[i], borrow != 0);
                borrow = u8::from(next);
                difference |= limb;
            }
        }
        if difference == 0 {
            Ordering::Equal
        } else if borrow != 0 {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    }
}

impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ring_search;
    use std::collections::VecDeque;

    #[test]
    fn borrow_across_limbs_and_wrapped_lookup() {
        let keys = [
            Key([0; 4]),
            Key([u64::MAX, 0, 0, 0]),
            Key([0, 1, 0, 0]),
            Key([u64::MAX, u64::MAX, u64::MAX, 0]),
            Key([0, 0, 0, 1]),
            Key([u64::MAX; 4]),
        ];
        let mut rows = VecDeque::with_capacity(keys.len());
        for (i, &key) in keys.iter().enumerate() {
            for (j, other) in keys.iter().enumerate() {
                assert_eq!(key.cmp(other), i.cmp(&j));
            }
            rows.push_back((key, [i as u64; 4]));
        }
        rows.pop_front();
        rows.push_back((Key([u64::MAX; 4]), [0; 4]));
        assert!(!rows.as_slices().1.is_empty());
        assert_eq!(ring_search::search(&rows, &keys[4]), Ok(3));
        assert_eq!(ring_search::search(&rows, &Key([0, 0, 1, 0])), Err(2));
        assert_eq!(ring_search::search(&rows, &keys[0]), Err(0));
    }
}
