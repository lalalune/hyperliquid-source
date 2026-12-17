//! Removal from the trackers' two-form map, 0x3ce4f30 and 0x3ce8580.

use bridge::small_map::{SmallMap, TREE_MIN_ROWS};
use std::collections::BTreeMap;

fn flat(keys: &[u32]) -> SmallMap<u32, u32> {
    SmallMap::Flat(keys.iter().map(|key| (*key, key * 10)).collect())
}

fn tree(rows: usize) -> SmallMap<u32, u32> {
    SmallMap::Tree(
        (0..rows as u32)
            .map(|key| (key, key * 10))
            .collect::<BTreeMap<_, _>>(),
    )
}

#[test]
fn flat_rows_keep_their_order() {
    let mut map = flat(&[1, 4, 6, 9]);
    assert_eq!(map.remove(&4), Some(40));
    assert_eq!(map, flat(&[1, 6, 9]));
    assert_eq!(map.remove(&9), Some(90));
    assert_eq!(map.remove(&1), Some(10));
    assert_eq!(map.remove(&6), Some(60));
    assert!(map.is_empty());
}

#[test]
fn a_missing_flat_key_changes_nothing() {
    let mut map = flat(&[1, 4]);
    for key in [0, 2, 5] {
        assert_eq!(map.remove(&key), None);
    }
    assert_eq!(map, flat(&[1, 4]));
}

#[test]
fn a_tree_turns_flat_below_32_rows() {
    let mut map = tree(TREE_MIN_ROWS + 1);
    assert_eq!(map.remove(&7), Some(70));
    assert_eq!(map.len(), 32);
    assert!(matches!(map, SmallMap::Tree(_)));
    assert_eq!(map.remove(&0), Some(0));
    let keys: Vec<u32> = (1..=32).filter(|key| *key != 7).collect();
    assert_eq!(map, flat(&keys));
}

#[test]
fn a_missing_key_also_turns_a_small_tree_flat() {
    let mut large = tree(TREE_MIN_ROWS);
    assert_eq!(large.remove(&99), None);
    assert_eq!(large, tree(TREE_MIN_ROWS));
    let mut small = tree(3);
    assert_eq!(small.remove(&99), None);
    assert_eq!(small, flat(&[0, 1, 2]));
}
