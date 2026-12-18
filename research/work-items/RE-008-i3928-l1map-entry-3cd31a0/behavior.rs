// MIT. Boundary tests for the independently authored L1Map implementation.
#![allow(dead_code)]

#[path = "l1map.rs"]
mod l1map;

use l1map::{Entry, L1Map, OccupiedEntry, VacantEntry};
use std::collections::{BTreeMap, VecDeque};

type Value = ([u64; 2], L1Map<u64, [u64; 5]>);
type Map = L1Map<[u8; 20], Value>;

fn key(n: u64) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[12..].copy_from_slice(&n.to_be_bytes());
    out
}

fn value(n: u64) -> Value {
    let mut inner = L1Map::new();
    if n & 1 != 0 {
        inner.insert(n, [n; 5]);
    }
    ([n, n + 1], inner)
}

fn small(n: usize) -> Map {
    L1Map::Small((0..n).map(|i| (key(i as u64), value(i as u64))).collect())
}

fn large(n: usize) -> Map {
    L1Map::Large((0..n).map(|i| (key(i as u64), value(i as u64))).collect::<BTreeMap<_, _>>())
}

#[test]
fn observed_layout_strides() {
    assert_eq!(std::mem::size_of::<Value>(), 48);
    assert_eq!(std::mem::size_of::<Map>(), 32);
    assert_eq!(std::mem::size_of::<(u64, [u64; 5])>(), 48);
    assert_eq!(std::mem::size_of::<([u8; 20], Value)>(), 72);
    assert_eq!(std::mem::align_of::<([u8; 20], Value)>(), 8);
}

#[test]
fn demotion_boundary_is_32() {
    for n in [1, 31, 32, 33, 63, 64] {
        let mut map = large(n);
        let present = key((n / 2) as u64);
        assert!(matches!(map.entry(present), Entry::Occupied(_)));
        assert_eq!(map.is_large(), n >= 32, "demotion at length {n}");
        assert_eq!(map.len(), n);
    }
}

#[test]
fn vacant_entry_promotes_only_at_64() {
    for n in [0, 1, 31, 32, 63, 64, 65] {
        let mut map = small(n);
        let missing = key(10_000);
        match map.entry(missing) {
            Entry::Vacant(VacantEntry::Small { idx, .. }) if n < 64 => {
                assert_eq!(idx, n);
            }
            Entry::Vacant(VacantEntry::Large(_)) if n >= 64 => {}
            _ => panic!("unexpected entry at length {n}"),
        }
        assert_eq!(map.is_large(), n >= 64, "promotion at length {n}");
    }
}

#[test]
fn occupied_miss_and_hit_have_distinct_results() {
    let mut map = small(64);
    match map.entry(key(7)) {
        Entry::Occupied(OccupiedEntry::Small { idx, .. }) => assert_eq!(idx, 7),
        _ => panic!("occupied key was not found"),
    }
    assert!(!map.is_large(), "an occupied hit must not promote");
    assert!(matches!(map.entry(key(999)), Entry::Vacant(_)));
}

#[test]
fn insertion_preserves_sorted_unique_keys() {
    let mut map = Map::new();
    for n in (0..65).chain([7, 31]) {
        match map.entry(key(n)) {
            Entry::Vacant(entry) => {
                entry.insert(value(n));
            }
            Entry::Occupied(mut entry) => {
                entry.insert(value(n + 100));
            }
        }
    }
    assert_eq!(map.len(), 65);
    let keys: Vec<_> = map.iter().map(|(k, _)| *k).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(keys, sorted);
    assert!(map.is_large());
}

#[test]
fn wrapped_small_ring_uses_logical_order() {
    let mut rows = VecDeque::new();
    for n in 0..16 {
        rows.push_back((key(n), value(n)));
    }
    for n in 0..4 {
        assert_eq!(rows.pop_front().unwrap().0, key(n));
    }
    for n in 16..20 {
        rows.push_back((key(n), value(n)));
    }
    // The logical sequence remains sorted while the allocation head is nonzero.
    assert!(rows.as_slices().1.len() > 0);
    let mut map = L1Map::Small(rows);
    for n in 4..20 {
        assert!(matches!(map.entry(key(n)), Entry::Occupied(_)));
    }
    assert_eq!(map.len(), 16);
}

#[test]
fn empty_and_single_row_boundaries() {
    let mut map = Map::new();
    assert!(matches!(map.entry(key(0)), Entry::Vacant(_)));
    map.insert(key(0), value(0));
    assert!(matches!(map.entry(key(0)), Entry::Occupied(_)));
    assert!(matches!(map.entry(key(1)), Entry::Vacant(_)));
    assert_eq!(map.len(), 1);
}

#[test]
fn duplicate_occupied_entry_does_not_promote_or_grow() {
    let mut map = small(64);
    let before = map.len();
    assert!(matches!(map.entry(key(63)), Entry::Occupied(_)));
    assert_eq!(map.len(), before);
    assert!(!map.is_large());
}
