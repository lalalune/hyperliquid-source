//! The trackers' two-form map: removal (0x3ce4f30, 0x3ce8580), entry
//! lookup (0x3ccc690, 0x3cd0480, 0x3ccbbb0), retain (0x3cea1d0, 0x3cea540),
//! and insertion.

use bridge::small_map::{
    Entry, OccupiedEntry, SmallMap, VacantEntry, FLAT_MAX_ROWS, TREE_MIN_ROWS,
};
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

fn full_flat() -> SmallMap<u32, u32> {
    flat(
        &(0..FLAT_MAX_ROWS as u32)
            .map(|key| key * 2)
            .collect::<Vec<_>>(),
    )
}

#[test]
fn a_flat_entry_names_the_sorted_place() {
    let mut map = flat(&[1, 4, 6]);
    assert!(matches!(
        map.entry(4),
        Entry::Occupied(OccupiedEntry::Flat { index: 1, .. })
    ));
    for (key, place) in [(0, 0), (5, 2), (9, 3)] {
        match map.entry(key) {
            Entry::Vacant(VacantEntry::Flat {
                index, key: kept, ..
            }) => {
                assert_eq!((index, kept), (place, key));
            }
            _ => panic!("key {key} is not stored"),
        }
    }
    assert_eq!(map, flat(&[1, 4, 6]));
}

#[test]
fn a_full_flat_map_grows_only_for_a_new_key() {
    let mut map = full_flat();
    assert!(matches!(
        map.entry(8),
        Entry::Occupied(OccupiedEntry::Flat { index: 4, .. })
    ));
    assert!(matches!(map, SmallMap::Flat(_)));
    match map.entry(9) {
        Entry::Vacant(VacantEntry::Tree(entry)) => assert_eq!(*entry.key(), 9),
        _ => panic!("expected a vacant tree entry"),
    }
    assert!(matches!(map, SmallMap::Tree(_)));
    assert!(map.iter().eq(full_flat().iter()));
}

#[test]
fn one_row_below_the_limit_stays_flat() {
    let mut map = full_flat();
    map.remove(&0);
    assert!(matches!(
        map.entry(9),
        Entry::Vacant(VacantEntry::Flat { index: 4, .. })
    ));
}

#[test]
fn a_small_tree_turns_flat_before_the_lookup() {
    let mut small = tree(TREE_MIN_ROWS - 1);
    assert!(matches!(
        small.entry(3),
        Entry::Occupied(OccupiedEntry::Flat { index: 3, .. })
    ));
    let mut large = tree(TREE_MIN_ROWS);
    match large.entry(3) {
        Entry::Occupied(OccupiedEntry::Tree(entry)) => assert_eq!(*entry.get(), 30),
        _ => panic!("expected an occupied tree entry"),
    }
    assert!(matches!(
        large.entry(99),
        Entry::Vacant(VacantEntry::Tree(_))
    ));
}

#[test]
fn retain_filters_flat_and_tree_and_flattens_small_tree() {
    let mut flat = full_flat();
    flat.retain(|k, v| {
        if *k <= 8 && *k % 4 == 0 {
            *v += 1;
            true
        } else {
            false
        }
    });
    assert!(matches!(flat, SmallMap::Flat(_)));
    let kept_flat: Vec<_> = flat.iter().map(|(&k, &v)| (k, v)).collect();
    assert_eq!(kept_flat, vec![(0, 1), (4, 41), (8, 81)]);

    let mut stay_tree = tree(TREE_MIN_ROWS + 4);
    stay_tree.retain(|k, _| *k >= 4);
    assert!(matches!(stay_tree, SmallMap::Tree(_)));
    assert_eq!(stay_tree.len(), TREE_MIN_ROWS);

    let mut shrunk = tree(TREE_MIN_ROWS);
    shrunk.retain(|k, v| {
        *v += 5;
        *k < 3
    });
    assert!(matches!(shrunk, SmallMap::Flat(_)));
    let kept_shrunk: Vec<_> = shrunk.iter().map(|(&k, &v)| (k, v)).collect();
    assert_eq!(kept_shrunk, vec![(0, 5), (1, 15), (2, 25)]);
}

#[test]
fn insert_and_entry_promote_replace_and_shrink() {
    let mut map = flat(&[2, 6]);
    assert_eq!(map.insert(4, 40), None);
    assert_eq!(map.insert(4, 44), Some(40));
    assert!(matches!(map, SmallMap::Flat(_)));
    let rows: Vec<_> = map.iter().map(|(&k, &v)| (k, v)).collect();
    assert_eq!(rows, vec![(2, 20), (4, 44), (6, 60)]);

    let mut full = full_flat();
    assert_eq!(full.insert(8, 88), Some(80));
    assert!(matches!(full, SmallMap::Flat(_)));
    assert_eq!(full.insert(9, 99), None);
    assert!(matches!(full, SmallMap::Tree(_)));
    assert_eq!(full.len(), FLAT_MAX_ROWS + 1);
    assert_eq!(full.insert(9, 909), Some(99));

    let mut small_tree = tree(TREE_MIN_ROWS - 1);
    assert_eq!(small_tree.insert(100, 1000), None);
    assert!(matches!(small_tree, SmallMap::Flat(_)));
    assert_eq!(small_tree.len(), TREE_MIN_ROWS);
}
