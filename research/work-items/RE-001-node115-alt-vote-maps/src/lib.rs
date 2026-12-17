//! `L1Map` and `BTreeMap` code for maps whose key is a governance vote action, and the destructors of those actions.
//! The keys are the typed actions. The values are layout stand-ins. rebuild.py says which functions equal which windows.
#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
mod l1_map;

use action::{ValidatorL1VoteAction, VoteGlobalAction};
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 {
        0
    } else {
        SMALL_CAPACITY_THRESHOLD
    }
}

/// The constructor of RE-001-node115-alt-l1map-bulk.
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    if has_duplicate_keys(&mut rows) {
        return None;
    }
    Some(from_sorted_rows(rows))
}

#[inline]
fn has_duplicate_keys<K: Ord, V>(rows: &mut Vec<(K, V)>) -> bool {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows.array_windows().any(|[a, b]| a.0 == b.0)
}

#[inline]
fn from_sorted_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
    if rows.len() > small_limit::<K, V>() {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    }
}

/// Callers. Each map method has two or more, so that it stays a separate function.
mod call {
    use super::*;
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        map.insert(key, value)
    }
    pub fn insert_again<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        black_box(1u8);
        map.insert(key, value)
    }
    pub fn replace<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        map.insert_in_place(key, value)
    }
    pub fn replace_again<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        black_box(1u8);
        map.insert_in_place(key, value)
    }
    pub fn entry<const N: u8, K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V, next: V) {
        black_box(N);
        *map.entry(key).or_insert(value) = next;
    }
    pub fn remove<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> Option<V> {
        map.remove(key)
    }
    pub fn remove_again<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) {
        black_box(map.remove(key));
    }
    pub fn has<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> bool {
        map.get_mut(key).is_some()
    }
    pub fn get_mut<'a, K: Ord, V>(map: &'a mut L1Map<K, V>, key: &K) -> Option<&'a mut V> {
        black_box(1u8);
        map.get_mut(key)
    }
    pub fn get<'a, K: Ord, V>(map: &'a L1Map<K, V>, key: &K) -> Option<&'a V> {
        map.get(key)
    }
    pub fn discard<K, V>(map: L1Map<K, V>) {
        drop(map)
    }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> {
        tree.insert(key, value)
    }
    pub fn tree_remove<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> {
        tree.remove(key)
    }
    pub fn tree_rows<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> {
        tree.into_iter().collect()
    }
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
        rows.into_iter().collect()
    }
    pub fn ring_rows<K, V>(ring: VecDeque<(K, V)>) -> Vec<(K, V)> {
        ring.into_iter().collect()
    }
    pub fn map_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> L1Map<K, V> {
        let mut map = L1Map::default();
        for (key, value) in rows {
            map.insert(key, value);
        }
        map
    }
}

macro_rules! constructions {
    ($($key:ty => $value:ty;)*) => {
        pub fn keep_constructions() {
            $(black_box(from_unique_rows::<$key, $value> as *const ());)*
        }
    };
}

macro_rules! insertions {
    ($($key:ty => $value:ty;)*) => {
        pub fn keep_insertions() {
            $(
                black_box(call::insert::<$key, $value> as *const ());
                black_box(call::insert_again::<$key, $value> as *const ());
                black_box(call::replace::<$key, $value> as *const ());
                black_box(call::replace_again::<$key, $value> as *const ());
                black_box(call::entry::<1, $key, $value> as *const ());
                black_box(call::entry::<2, $key, $value> as *const ());
                black_box(call::entry::<3, $key, $value> as *const ());
            )*
        }
    };
}

macro_rules! removals {
    ($($key:ty => $value:ty;)*) => {
        pub fn keep_removals() {
            $(
                black_box(call::remove::<$key, $value> as *const ());
                black_box(call::remove_again::<$key, $value> as *const ());
                black_box(call::has::<$key, $value> as *const ());
                black_box(call::get_mut::<$key, $value> as *const ());
                black_box(call::get::<$key, $value> as *const ());
                black_box(call::discard::<$key, $value> as *const ());
                black_box(call::tree_insert::<$key, $value> as *const ());
                black_box(call::tree_remove::<$key, $value> as *const ());
                black_box(call::tree_rows::<$key, $value> as *const ());
                black_box(call::tree_from_rows::<$key, $value> as *const ());
                black_box(call::ring_rows::<$key, $value> as *const ());
                black_box(call::map_from_rows::<$key, $value> as *const ());
            )*
        }
    };
}

/// Value of the maps keyed by `ValidatorL1VoteAction`, in memory order: 128 bytes.
#[repr(C)]
pub struct Vote(
    String,
    L1Map<String, (u64, u64)>,
    [u64; 2],
    L1Map<u64, [u64; 3]>,
    [u64; 3],
);

/// Value of the maps keyed by `VoteGlobalAction`: 64 bytes.
type Votes = (L1Map<Bytes<20>, u64>, L1Map<u64, u64>);

const _: () = assert!(size_of::<(VoteGlobalAction, Votes)>() == 304 && size_of::<VoteGlobalAction>() == 240);
const _: () = assert!(size_of::<(ValidatorL1VoteAction, Vote)>() == 304 && size_of::<ValidatorL1VoteAction>() == 176);

constructions! { VoteGlobalAction => Votes; ValidatorL1VoteAction => Vote; }
insertions! { VoteGlobalAction => Votes; ValidatorL1VoteAction => Vote; }
removals! { VoteGlobalAction => Votes; ValidatorL1VoteAction => Vote; }

pub fn keep() {
    keep_constructions();
    keep_insertions();
    keep_removals();
}
