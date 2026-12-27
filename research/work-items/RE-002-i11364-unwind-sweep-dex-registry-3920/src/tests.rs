// SPDX-License-Identifier: MIT
//! Behavioral controls for the two node #115 key collectors.
use super::{filtered_keys, keys, Value176};
use crate::l1map::L1Map;
use std::collections::{BTreeMap, VecDeque};

fn row(word: u64) -> Value176 {
    // Every other word disagrees with the predicate at byte 0x48.
    let mut value = [u64::from(word == 0); 22];
    value[9] = word;
    Value176(value)
}

#[test]
fn empty_and_fully_rejected_rows_return_an_empty_vector() {
    for n in [0, 1, 12, 257] {
        let ring = L1Map::Ring((0..n).map(|k| (k, row(0))).collect());
        let tree = L1Map::Tree((0..n).map(|k| (k, row(0))).collect());
        assert!(filtered_keys(&ring).is_empty());
        assert!(filtered_keys(&tree).is_empty());
    }
}

#[test]
fn the_second_deque_slice_can_supply_the_first_hit() {
    let mut rows = VecDeque::with_capacity(12);
    let n = rows.capacity();
    for k in 0..n {
        rows.push_back((k as u64, row(0)));
    }
    for k in 0..8 {
        rows.pop_front().unwrap();
        rows.push_back((u64::MAX - k, row(1 << (56 + k))));
    }
    let (first, second) = rows.as_slices();
    assert_eq!((first.len(), second.len()), (n - 8, 8));
    let expected: Vec<u64> = (0..8).map(|k| u64::MAX - k).collect();
    assert_eq!(filtered_keys(&L1Map::Ring(rows)), expected);
}

#[test]
fn crossing_the_wrap_and_growing_the_vector_preserve_row_order() {
    let mut rows = VecDeque::with_capacity(48);
    let n = rows.capacity() as u64;
    for k in 0..n {
        rows.push_back((k, row(u64::MAX)));
    }
    for k in 0..17 {
        rows.pop_front().unwrap();
        rows.push_back((k, row(1)));
    }
    assert!(!rows.as_slices().1.is_empty());
    let expected: Vec<_> = (17..n).chain(0..17).collect();
    let map = L1Map::Ring(rows);
    assert_eq!(filtered_keys(&map), expected);
    assert_eq!(filtered_keys(&map), expected);
}

#[test]
fn tree_walk_keeps_only_the_nonzero_word_in_key_order() {
    let mut rows = BTreeMap::new();
    let mut expected = Vec::new();
    for k in (0..257_u64).rev() {
        let keep = k % 3 != 1;
        rows.insert(k, row(if keep { 1 << (k % 64) } else { 0 }));
        if keep {
            expected.push(k);
        }
    }
    expected.reverse();
    let tree = L1Map::Tree(rows);
    assert_eq!(filtered_keys(&tree), expected);
    assert_eq!(tree.iter().size_hint(), (257, Some(257)));
}

#[test]
fn option_rows_preserve_zero_keys_and_rejected_values() {
    let pairs = [(u64::MAX, 0), (0, 0), (1, 1 << 63), (5, 0)];
    let ring = L1Map::Ring(pairs.map(|(k, v)| (k, row(v))).into());
    let tree = L1Map::Tree(pairs.map(|(k, v)| (k, row(v))).into());
    assert_eq!(keys(&ring), [Some(u64::MAX), Some(0), Some(1), Some(5)]);
    assert_eq!(keys(&tree), [Some(0), Some(1), Some(5), Some(u64::MAX)]);
    assert_eq!(filtered_keys(&tree), [1]);
    assert_eq!(filtered_keys(&ring), [1]);
    assert_eq!(super::all_keys(&ring), [u64::MAX, 0, 1, 5]);
    assert!(keys(&L1Map::Tree(BTreeMap::new())).is_empty());
    assert!(keys(&L1Map::Ring(VecDeque::new())).is_empty());
}
