//! `L1Map` construction for values that own a `BTreeMap`, compiled as a library.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

type Tree = BTreeMap<u64, u64>;
type ByAddress = BTreeMap<Bytes<20>, u64>;

const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 { 0 } else { SMALL_CAPACITY_THRESHOLD }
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

/// A second user of each tree iterator, so that `IntoIter::dying_next` stays a separate function.
#[inline(never)]
pub fn consume<I: IntoIterator>(items: I, each: fn(I::Item)) {
    for item in items {
        each(item);
    }
}

fn keep_tree<T: IntoIterator>() {
    black_box(consume::<T> as *const ());
    black_box(std::ptr::drop_in_place::<T> as *const ());
}

macro_rules! constructions {
    ($key:ty: $($value:ty,)*) => { $(black_box(from_unique_rows::<$key, $value> as *const ());)* };
}

/// Trees alone, and with plain words before or after them.
fn keep_key<K: Ord>() {
    constructions! { K:
        Tree, ByAddress, BTreeMap<u32, u64>, BTreeSet<u64>, BTreeMap<u64, Words<2>>,
        (ByAddress, Words<1>), (Words<1>, ByAddress),
        (Tree, Words<2>), (Words<2>, Tree),
        (ByAddress, Words<3>), (Words<3>, ByAddress),
        (Tree, Words<4>), (Words<4>, Tree),
        (ByAddress, Words<5>),
        (Tree, Words<6>),
        (ByAddress, Words<7>),
        (Tree, Words<8>),
        (ByAddress, Words<9>),
        (Tree, Words<10>),
        (ByAddress, Words<11>),
        (Tree, Words<12>),
        (ByAddress, Words<13>),
        (Tree, Words<14>),
        (ByAddress, Words<15>),
        (Tree, Words<16>),
        (ByAddress, Words<17>),
        (Tree, Words<18>),
        (ByAddress, Words<19>),
        (Tree, u32), (Tree, bool), (Tree, Tree), (Tree, String), (Tree, Option<u32>),
        Option<Tree>, (u64, Option<Tree>),
    }
}

pub fn keep() {
    keep_tree::<Tree>();
    keep_tree::<ByAddress>();
    keep_tree::<BTreeMap<u32, u64>>();
    keep_tree::<BTreeSet<u64>>();
    keep_tree::<BTreeMap<u64, Words<2>>>();
    keep_key::<Bytes<20>>();
    keep_key::<u64>();
    keep_key::<u8>();
    keep_key::<u32>();
    keep_key::<u16>();
    keep_key::<Bytes<16>>();
    keep_key::<Bytes<32>>();
    keep_key::<(u64, Bytes<20>)>();
    keep_key::<(Bytes<20>, u64)>();
    keep_key::<(u64, u64)>();
}
