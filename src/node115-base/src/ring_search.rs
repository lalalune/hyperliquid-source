//! Binary search on sorted key/value rows in a possibly wrapped deque.
//! Node #115 uses the logical index across both contiguous spans.

use std::cmp::Ordering;
use std::collections::VecDeque;

/// Compare just the key, even when the value has no ordering.
pub fn compare_key<K: Ord, V>(needle: &K) -> impl Fn(&(K, V)) -> Ordering + '_ {
    move |(key, _)| key.cmp(needle)
}

/// Return a matching index or the insertion position for a missing key.
/// Rows must be ordered by key. Duplicate keys can yield any matching row.
pub fn search<K: Ord, V>(rows: &VecDeque<(K, V)>, needle: &K) -> Result<usize, usize> {
    rows.binary_search_by(compare_key(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_splits<K: Ord + Copy, V: Clone>(ordered: &[K], value: V) {
        let keys: Vec<_> = ordered.iter().skip(1).step_by(2).copied().collect();
        let mut rows = VecDeque::with_capacity(keys.len());
        assert_eq!(search(&rows, &ordered[0]), Err(0));
        for offset in 0..keys.len() {
            rows.clear();
            rows.extend(keys.iter().map(|key| (*key, value.clone())));
            if offset != 0 {
                let first = rows.pop_front().unwrap();
                rows.push_back(first);
                for (row, key) in rows.iter_mut().zip(&keys) {
                    row.0 = *key;
                }
                assert!(!rows.as_slices().1.is_empty());
            }
            for (i, needle) in ordered.iter().enumerate() {
                let expected = if i % 2 == 1 { Ok(i / 2) } else { Err(i / 2) };
                assert_eq!(search(&rows, needle), expected);
            }
        }
    }

    #[test]
    fn signed_first_field_then_unsigned_tiebreaks() {
        check_splits(
            &[
                (i32::MIN, 0, 0),
                (-1, u32::MAX, u32::MAX),
                (0, 0, 0),
                (0, 0, 1),
                (0, 0, u32::MAX),
                (0, u32::MAX, 0),
                (0, u32::MAX, 1),
                (i32::MAX, 0, 0),
                (i32::MAX, u32::MAX, u32::MAX),
            ],
            [u32::MAX; 7],
        );
    }

    #[test]
    fn flag_breaks_ties_after_unsigned_word() {
        check_splits(
            &[
                (0_u64, false),
                (0, true),
                (1, false),
                (1, true),
                (1 << 63, false),
                (1 << 63, true),
                (u64::MAX - 1, true),
                (u64::MAX, false),
                (u64::MAX, true),
            ],
            [u64::MAX; 3],
        );
    }
}
