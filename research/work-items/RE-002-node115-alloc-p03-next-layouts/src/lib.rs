//! Key and value layouts read from node 115 DedupSortedIter::next code (the tree constructor from sorted rows),
//! built under several codegen-unit counts (rebuild.py BUILDS). The types are layout stand-ins.
#![allow(dead_code)]
#[cfg(not(feature = "evr"))]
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

/// The Hip3 deploy action of dex-registry-sub-deployers-115 (15 plain actions at tags 8..=22, eight hip3Star actions
/// at tags 0..=7 in the niche of the dataful variant) paired with a 20-byte address: the 21-byte, align-1 key of the set
/// searched by node 0x35be0b0 (called twice from the sub-deployer membership code near 0x469e170). Names are stand-ins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StarKind { S0, S1, S2, S3, S4, S5, S6, S7 }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Action { A0, A1, A2, A3, A4, A5, A6, A7, A8, A9, A10, A11, A12, A13, A14, Star(StarKind) }

/// The 48-byte set key searched by node 0x35bf190 (called from insert 0x3900c50): an address compared first, then a
/// two-variant word enum (variant order, then the word unsigned), then a signed word. rustc places the address last.
/// With Option<u64> in place of Opt the search is 565 bytes (the tag is tested as a bool); the node tests a full word.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Opt { No, Yes(u64) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AddrKey { addr: [u8; 20], x: Opt, y: i64 }

#[cfg(feature = "search")]
pub mod search {
    use super::*;
    use std::collections::BTreeSet;
    /// Two lookups of one address under two actions, as in the node caller; keeps search_tree out of line.
    #[inline(never)]
    pub fn both(s: &BTreeSet<(Action, [u8; 20])>, a: Action, b: Action, who: &[u8; 20]) -> bool {
        s.contains(&(a, *who)) && s.contains(&(b, *who))
    }
}

/// The per-value context of RE-002-node115-sysroot-residual-census harness rsc6_enumvec_rv1 (crate hl_evr1_a, 3 units):
/// one generic fn keeping the outer from_iter, the inner map drop, next and IntoIter drop, the value drop and remove,
/// over V = Result<VecDeque<(A, B)>, BTreeMap<A, B>> (the L1Map layout). With the feature evr the rest of keep() is left
/// out and the allocator is declared in the binary, as in that harness.
#[cfg(feature = "evr")]
pub mod evr {
    use std::collections::{btree_map, BTreeMap, VecDeque};
    use std::hint::black_box;
    pub type R<A, B> = Result<VecDeque<(A, B)>, BTreeMap<A, B>>;
    pub type K20 = [u8; 20];
    #[inline(never)]
    pub fn g<A: Ord + 'static, B: 'static>() {
        black_box(<BTreeMap<K20, R<A, B>> as FromIterator<(K20, R<A, B>)>>::from_iter::<Vec<(K20, R<A, B>)>> as fn(Vec<(K20, R<A, B>)>) -> BTreeMap<K20, R<A, B>>);
        black_box(core::ptr::drop_in_place::<BTreeMap<A, B>> as unsafe fn(*mut BTreeMap<A, B>));
        black_box(<btree_map::IntoIter<A, B> as Iterator>::next as fn(&mut btree_map::IntoIter<A, B>) -> Option<(A, B)>);
        black_box(core::ptr::drop_in_place::<btree_map::IntoIter<A, B>> as unsafe fn(*mut btree_map::IntoIter<A, B>));
        black_box(core::ptr::drop_in_place::<R<A, B>> as unsafe fn(*mut R<A, B>));
        black_box(BTreeMap::<K20, R<A, B>>::remove::<K20> as fn(&mut BTreeMap<K20, R<A, B>>, &K20) -> Option<R<A, B>>);
    }
}

pub mod call {
    use super::*;
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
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
    #[cfg(feature = "evr")]
    {
        // The harness instantiations plus the 48-byte inner row of node 0x36537b0 ((u64,), [u64; 5]).
        evr::g::<(u64,), u64>();
        evr::g::<(u64,), [u64; 13]>();
        evr::g::<(u64,), [u64; 5]>();
        evr::g::<((evr::K20,),), [u64; 9]>();
        evr::g::<(evr::K20,), u64>();
    }
    #[cfg(not(feature = "evr"))]
    black_box(call::tree_rows::<[u8; 20], [u64; 2]> as *const ());
    #[cfg(not(feature = "evr"))]
    black_box(call::tree_drop::<[u8; 20], [u64; 2]> as *const ());
    #[cfg(not(feature = "evr"))]
    black_box(call::tree_drop_again::<[u8; 20], [u64; 2]> as *const ());
    #[cfg(not(feature = "evr"))]
    black_box(call::tree_rows_again::<[u8; 20], [u64; 2]> as *const ());
    #[cfg(feature = "kv")]
    {
        black_box(first_match as *const ());
        black_box(std::ptr::drop_in_place::<std::collections::btree_map::IntoIter<Key, Value>> as *const ());
        trees!([u8; 20] => L1Map<Key, Value>);
    }
    #[cfg(not(feature = "evr"))]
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
    #[cfg(feature = "search")]
    {
        black_box(search::both as *const ());
        black_box(call::tree_insert::<AddrKey, ()> as *const ());
    }
}
