//! Key and value layouts read from node 115 DedupSortedIter::next code (the tree constructor from sorted rows),
//! built under several codegen-unit counts (rebuild.py BUILDS). The types are layout stand-ins.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeMap;
use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct Pair<A, B>(A, B);

pub mod call {
    use super::*;
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }
    pub fn tree_from_rows_again<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { black_box(1u8); rows.into_iter().collect() }
    pub fn tree_drop<K, V>(tree: BTreeMap<K, V>) { drop(tree) }
    pub fn tree_drop_again<K, V>(tree: BTreeMap<K, V>) { black_box(1u8); drop(tree) }
    pub fn map_drop<K, V>(map: L1Map<K, V>) { drop(map) }
    pub fn map_drop_again<K, V>(map: L1Map<K, V>) { black_box(1u8); drop(map) }
    pub fn tree_pop<K, V>(tree: BTreeMap<K, V>) -> Option<(K, V)> { tree.into_iter().next_back() }
    pub fn tree_rows<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> { tree.into_iter().collect() }
    pub fn tree_rows_again<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> { black_box(1u8); tree.into_iter().collect() }
}

macro_rules! trees { ($($k:ty => $v:ty),*) => { $(
    black_box(call::tree_from_rows::<$k, $v> as *const ());
    black_box(call::tree_from_rows_again::<$k, $v> as *const ());
)* } }

pub fn keep() {
    black_box(call::tree_rows::<[u8; 20], [u64; 2]> as *const ());
    black_box(call::tree_drop::<[u8; 20], [u64; 2]> as *const ());
    black_box(call::tree_drop_again::<[u8; 20], [u64; 2]> as *const ());
    black_box(call::tree_rows_again::<[u8; 20], [u64; 2]> as *const ());
    trees!([u8; 20] => Pair<L1Map<[u8; 20], [u64; 2]>, [u64; 3]>);
}
