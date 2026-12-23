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

/// Layout stand-ins copied from RE-002-node115-l1map-nested-drops/probe.rs: a 40-byte key and a 48-byte value
/// released through table slot +0x20. The table and callbacks are never created.
#[repr(C)]
pub struct Table<T> {
    reserved: [u64; 4],
    release: fn(&mut T, u64, u64),
}
#[repr(C)]
pub struct Key {
    table: &'static Table<[u64; 2]>,
    a: u64,
    b: u64,
    tail: [u64; 2],
}
impl Drop for Key {
    #[inline]
    fn drop(&mut self) {
        (self.table.release)(&mut self.tail, self.a, self.b)
    }
}
#[repr(C)]
pub struct Value {
    tag: u64,
    reserved: u64,
    table: &'static Table<u64>,
    a: u64,
    b: u64,
    tail: u64,
}
impl Drop for Value {
    #[inline]
    fn drop(&mut self) {
        if self.tag == 0 {
            (self.table.release)(&mut self.tail, self.a, self.b)
        }
    }
}
#[cfg(feature = "kv")]
/// Leaves the tree iterator destructor out of line, as in the node (0x3938810).
pub fn first_match(tree: BTreeMap<Key, Value>) -> u64 {
    for (key, _) in tree { if key.a == 7 { return key.b; } }
    0
}

/// A 16-byte key read from node 0x36571a0: a one-byte tag, a byte at +1 in every variant, and a word at +8 in variant 1.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tagged { A(u8), B(u64, u8) }

/// The margin-table rows of RE-012-info-meta-by-name-115 (56 bytes) and its deduplication: keep the last payload of
/// each run of equal keys.
#[cfg(feature = "tables")]
#[inline(never)]
pub fn dedup_tables(v: &mut Vec<(u32, (String, Vec<[u64; 2]>))>) {
    v.dedup_by(|a, b| {
        if a.0 == b.0 {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    })
}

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
    #[cfg(feature = "kv")]
    {
        black_box(first_match as *const ());
        black_box(std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<Key, Value>> as *const ());
        trees!([u8; 20] => L1Map<Key, Value>);
    }
    trees!([u8; 20] => Pair<L1Map<[u8; 20], [u64; 2]>, [u64; 3]>);
    #[cfg(feature = "rows")]
    {
        // Two more users of the inner tree iterator keep IntoIter::dying_next out of line (node 0x3911880).
        black_box(call::tree_rows::<u64, [u32; 19]> as *const ());
        black_box(call::tree_pop::<u64, [u32; 19]> as *const ());
        trees!(u64 => L1Map<u64, [u32; 19]>);
        // The same for a 32-byte inner row, and a 20-byte key whose value is (Option<Vec<[u64; 2]>>, [u64; 2]).
        black_box(call::tree_rows::<u64, [u32; 5]> as *const ());
        black_box(call::tree_pop::<u64, [u32; 5]> as *const ());
        trees!(u64 => L1Map<u64, [u32; 5]>);
        trees!([u8; 20] => Pair<Option<Vec<[u64; 2]>>, [u64; 2]>);
    }
    #[cfg(feature = "rows2")]
    {
        // Rows with an inner map of 44-byte rows (u64 key, 36-byte value), the tree of node 0x3904b80.
        black_box(call::tree_rows::<u64, [u32; 9]> as *const ());
        black_box(call::tree_pop::<u64, [u32; 9]> as *const ());
        trees!(Tagged => Pair<L1Map<u64, [u32; 9]>, [u64; 3]>);
        trees!([u8; 20] => Pair<L1Map<u64, [u32; 9]>, u64>);
    }
    #[cfg(feature = "tables")]
    black_box(dedup_tables as *const ());
}
