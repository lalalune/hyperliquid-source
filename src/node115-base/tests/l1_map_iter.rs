//! The reverse steps in #115 at 0x2666c80 and 0x4e2a4e0 consume one borrowed row.
use node115_base::l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, VecDeque};

type Rows = L1Map<u64, [u8; 32]>;

fn row(k: u64) -> (u64, [u8; 32]) {
    (k, [k as u8; 32])
}

fn check_ends(map: &Rows, keys: std::ops::Range<u64>) {
    for cycle in [1, 2, 3] {
        let mut remaining = keys.clone();
        let mut rows = map.iter();
        for i in 0..map.len() {
            let n = map.len() - i;
            assert_eq!(rows.size_hint(), (n, Some(n)));
            let (key, value, expected) = if i % cycle == 0 {
                let (k, v) = rows.next_back().unwrap();
                (k, v, remaining.next_back().unwrap())
            } else {
                let (k, v) = rows.next().unwrap();
                (k, v, remaining.next().unwrap())
            };
            assert_eq!((*key, *value), row(expected));
            assert!(std::ptr::eq(value, map.get(key).unwrap()));
        }
        assert_eq!(rows.size_hint(), (0, Some(0)));
        assert_eq!(rows.next_back(), None);
        assert_eq!(rows.next(), None);
        assert_eq!(rows.next_back(), None);
    }
}

#[test]
fn wrapped_deque_crosses_the_seam_exactly_once() {
    let mut rows = VecDeque::with_capacity(8);
    rows.extend((0..8).map(row));
    rows.drain(0..3);
    rows.extend((8..11).map(row));
    assert!(!rows.as_slices().1.is_empty());
    check_ends(&Rows::Small(rows), 3..11);
}

#[test]
fn empty_singleton_and_multi_level_tree() {
    for n in [0, 1, 11, 12, 239] {
        let rows = (0..n).rev().map(row).collect::<BTreeMap<_, _>>();
        check_ends(&Rows::Large(rows), 0..n);
    }
}

#[test]
fn before_and_after_tree_promotion() {
    let mut map = Rows::new();
    check_ends(&map, 0..0);
    for k in 0..=SMALL_CAPACITY_THRESHOLD as u64 {
        let (key, value) = row(k);
        map.insert(key, value);
        assert_eq!(
            matches!(map, Rows::Small(_)),
            k < SMALL_CAPACITY_THRESHOLD as u64
        );
        check_ends(&map, 0..k + 1);
    }
}
