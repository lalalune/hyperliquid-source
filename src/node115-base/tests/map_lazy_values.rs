//! #115 0x24226c0 / 0x4da4790 and 0x2422930 / 0x4da5330.
//! In both pairs the constructor call is dominated by the vacant branch.
use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};

fn rows(size: u64) -> L1Map<u64, u64> {
    let mut map = L1Map::new();
    for i in 0..size {
        map.insert(i * 2, i);
    }
    map
}

#[test]
fn hit_skips_constructor_and_miss_returns_the_inserted_slot() {
    for n in [1, 31, 32, 63, 64, 65] {
        for key in [1, n | 1, n * 2 + 1] {
            let mut map = rows(n);
            let last = n * 2 - 2;
            assert_eq!(*map.entry(last).or_insert_with(|| panic!("hit")), n - 1);
            assert_eq!(map.is_large(), n > 64);
            let mut calls = 0;
            let value = map.entry(key).or_insert_with(|| {
                calls += 1;
                u64::MAX
            });
            assert_eq!(*value, u64::MAX);
            *value = 37;
            assert_eq!(calls, 1);
            assert_eq!(map.len(), n as usize + 1);
            assert_eq!(map.is_large(), n >= 64);
            assert_eq!(*map.entry(key).or_insert_with(|| panic!("second hit")), 37);
        }
    }
}

#[test]
fn failed_construction_after_lookup_does_not_publish_a_row() {
    for n in [4, 64, 65] {
        let mut map = rows(n);
        let result = catch_unwind(AssertUnwindSafe(|| {
            map.entry(1).or_insert_with(|| panic!("constructor"));
        }));
        assert!(result.is_err());
        assert!(map.get(&1).is_none());
        assert_eq!(map.len(), n as usize);
        assert_eq!(map.is_large(), n >= 64);
        for i in 0..n {
            assert_eq!(map.get(&(i * 2)), Some(&i));
        }
    }
}

#[test]
fn wrapped_hits_and_bad_occupied_indexes_never_invoke_the_constructor() {
    let mut rows = VecDeque::with_capacity(8);
    rows.extend((0..8).map(|i: u64| (i, i)));
    rows.rotate_left(3);
    assert!(!rows.as_slices().1.is_empty());
    for idx in [0, 4, 5, 7, 8, usize::MAX] {
        let before = rows.clone();
        let mut called = false;
        let result = catch_unwind(AssertUnwindSafe(|| {
            let entry = Entry::Occupied(OccupiedEntry::Small {
                map: &mut rows,
                idx,
            });
            *entry.or_insert_with(|| {
                called = true;
                400
            })
        }));
        assert!(!called);
        if idx < rows.len() {
            assert_eq!(result.unwrap(), before[idx].1);
        } else {
            let error = result.unwrap_err();
            assert_eq!(
                error.downcast_ref::<String>().unwrap(),
                "Out of bounds access"
            );
        }
        assert_eq!(rows, before);
    }
}
