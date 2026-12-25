// SPDX-License-Identifier: MIT
use dex_registry_filter_keys::{
    keys::{filtered_keys, Value176},
    l1map::L1Map,
};

/// Successful selection before the joins at 0x2a84fdc, 0x55822fe and 0x558540e.
/// Keep the incoming r8 and r9 words separate until their source type is known.
pub fn select_keys(map: &L1Map<u64, Value176>, selector: u64, key: u64) -> Vec<u64> {
    if selector == 1 {
        filtered_keys(map)
    } else {
        vec![key]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn row(key: u64, word: u64) -> (u64, Value176) {
        let mut value = Value176([u64::MAX; 22]);
        value.0[9] = word;
        (key, value)
    }

    #[test]
    fn singleton_bypasses_membership_and_filter() {
        let map = L1Map::Tree([row(3, 0), row(5, 1)].into());
        for selector in [0, 2, (1 << 32) + 1, u64::MAX] {
            for key in [0, 3, u64::MAX] {
                let result = select_keys(&map, selector, key);
                assert_eq!(result, [key]);
                assert_eq!(result.capacity(), 1);
            }
        }
    }

    #[test]
    fn tree_ignores_key_and_keeps_high_bit() {
        let map = L1Map::Tree([row(9, 1), row(3, 1 << 63), row(5, 0)].into());
        assert_eq!(select_keys(&map, 1, 5), [3, 9]);
        assert!(select_keys(&L1Map::Tree(Default::default()), 1, 5).is_empty());
    }

    #[test]
    fn ring_crosses_split_after_rejected_row() {
        let mut rows = VecDeque::with_capacity(4);
        for rejected in [VecDeque::new(), VecDeque::from([row(7, 0)])] {
            let result = select_keys(&L1Map::Ring(rejected), 1, 7);
            assert!(result.is_empty());
            assert_eq!(result.capacity(), 0);
        }
        let n = rows.capacity();
        for i in 0..n {
            rows.push_back(row(i as u64, 0));
        }
        rows.drain(..n - 2);
        rows[0] = row(8, 1);
        rows.push_back(row(2, 1 << 63));
        rows.push_back(row(4, 0));
        assert_eq!(rows.as_slices().0.len(), 2);
        assert_eq!(select_keys(&L1Map::Ring(rows), 1, 7), [8, 2]);
    }
}
