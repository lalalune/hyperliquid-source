// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
#![allow(dead_code)]

#[path = "../RE-006-node115-priority-range/crate/roots.rs"]
mod book;

use book::{Level, mymap::L1Map};
use std::collections::VecDeque;

type Levels = L1Map<i64, Level>;

fn level(size: u64) -> Level {
    Level { total_sz: size, ..Default::default() }
}

#[test]
fn search_across_split() {
    assert_eq!(size_of::<(i64, Level)>(), 0x88);
    let mut ring = VecDeque::with_capacity(5);
    for key in [-8, -7, -6, i64::MIN, -1] {
        ring.push_back((key, level(1)));
    }
    ring.drain(..3);
    for key in [0, 1, i64::MAX] {
        ring.push_back((key, level(2)));
    }
    assert_eq!(ring.as_slices().0.len(), 2);
    let mut map = Levels::Small(ring);
    for (key, size) in [(i64::MIN, 1), (-1, 1), (0, 2), (1, 2), (i64::MAX, 2)] {
        assert_eq!(book::entry(&mut map, key).or_default().total_sz, size);
    }
    assert_eq!(book::entry(&mut map, -2).or_default().total_sz, 0);
    assert_eq!(map.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
               [i64::MIN, -2, -1, 0, 1, i64::MAX]);
}

#[test]
fn miss_at_capacity_only() {
    let mut map = Levels::default();
    for key in 0..64 {
        book::entry(&mut map, key).or_default().total_sz = key as u64;
    }
    assert!(!map.is_large());
    assert_eq!(book::entry(&mut map, 63).or_default().total_sz, 63);
    assert!(!map.is_large());
    book::entry(&mut map, -1).or_default();
    assert!(map.is_large());
    assert_eq!(map.len(), 65);
    assert_eq!(map.get(&63).unwrap().total_sz, 63);
}

#[test]
fn demotion_is_strict() {
    for n in [0, 1, 31, 32] {
        let mut map = Levels::Large((0..n).rev().map(|k| (k, level(k as u64))).collect());
        let _ = book::entry(&mut map, 17);
        assert_eq!(map.is_large(), n >= 32);
        assert_eq!(map.len(), n as usize);
        for (i, (key, value)) in map.iter().enumerate() {
            assert_eq!((*key, value.total_sz), (i as i64, i as u64));
        }
    }
}
