// SPDX-License-Identifier: MIT
//! Shared argument projection for selector 6, mode 4 in the three #115 callers.
//! The callback captures the receiver and any caller-specific trailing arguments.
use dex_registry_option_keys::{
    keys::{keys, Value176},
    l1map::L1Map,
};

pub fn mode_four(
    map: &L1Map<u64, Value176>,
    context: &[u8; 20],
    mut visit: impl FnMut([u8; 20], u64, u64, u64),
) {
    let entries = keys(map);
    for entry in entries {
        // This producer guarantees tag 1. Other selectors can carry an
        // index in the second word even for tag 0.
        let key = entry.expect("selector 6 produces only tagged keys");
        visit(*context, key, 0, key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn row(k: u64) -> (u64, Value176) {
        (k, Value176([42; 22]))
    }

    fn check(map: L1Map<u64, Value176>, expected: &[u64]) {
        let context = std::array::from_fn(|i| i as u8);
        let mut actual = Vec::new();
        mode_four(&map, &context, |bytes, a, b, c| {
            assert_eq!(bytes, context);
            assert_eq!((b, c), (0, a));
            actual.push(a);
        });
        assert_eq!(actual, expected);
    }

    #[test]
    fn empty_inputs() {
        check(L1Map::Ring(VecDeque::new()), &[]);
        check(L1Map::Tree(BTreeMap::new()), &[]);
    }

    #[test]
    fn exact_end_of_first_slice() {
        let mut rows = VecDeque::with_capacity(4);
        rows.extend([1, 2, 3, 4].map(row));
        rows.pop_front();
        assert!(rows.as_slices().1.is_empty());
        check(L1Map::Ring(rows), &[2, 3, 4]);
    }

    #[test]
    fn wrapped_full_ring() {
        let mut rows = VecDeque::with_capacity(4);
        rows.extend([1, 2, u64::MAX, 0].map(row));
        rows.pop_front();
        rows.push_back(row(7));
        assert!(!rows.as_slices().1.is_empty());
        check(L1Map::Ring(rows), &[2, u64::MAX, 0, 7]);
    }

    #[test]
    fn multi_level_tree() {
        let rows = (0..32).rev().map(row).collect();
        check(L1Map::Tree(rows), &(0..32).collect::<Vec<_>>());
    }
}
