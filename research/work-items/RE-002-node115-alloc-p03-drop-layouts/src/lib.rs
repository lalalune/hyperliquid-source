//! Element layouts read from node 115 drop code: vec::IntoIter and VecDeque destructors, the key/value drop of a tree node,
//! built under several codegen-unit counts (rebuild.py BUILDS). The types are layout stand-ins.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct Pair<A, B>(A, B);
#[repr(C)]
pub struct Three<A, B, C>(A, B, C);

/// A record whose destructor is too large to inline and can unwind (RE-002-node115-alloc-p03-unit-splits).
#[repr(C)]
pub struct Large<const WORDS: usize>(String, Vec<[u64; 4]>, Option<Box<dyn Fn()>>, Option<Vec<[u64; 6]>>, Vec<String>,
    Option<Vec<String>>, Vec<[u64; 2]>, Option<Box<dyn Fn()>>, [u64; WORDS]);

/// 72 bytes: a string, an optional string and a list of strings. The node drops them in that order and keeps the
/// optional string last in memory.
pub struct Named { name: String, note: Option<String>, tags: Vec<String> }
const _: () = assert!(std::mem::offset_of!(Named, note) == 0x30 && std::mem::offset_of!(Named, tags) == 0x18);

/// Six strings and a word, 152 bytes.
#[repr(C)]
pub struct Six(String, String, String, String, String, String, u64);

/// 88 bytes; the first word is a capacity, so its niche tags the enum below.
#[repr(C)]
pub struct Body(Vec<Large<36>>, Option<Vec<String>>, Option<Box<dyn Fn()>>, Vec<String>);
pub enum Entry88 { Full(Body), Text(Option<Option<String>>) }

/// A one-byte tag with 40 values; three variants own strings. A byte right after the tag keeps the tag one byte wide.
pub enum Act {
    V00([u64; 8]), V01(u8), V02, V03, V04, V05, V06, V07, V08, V09, V0a, V0b, V0c, V0d, V0e, V0f,
    V10(String, String), V11, V12, V13(String), V14, V15, V16, V17, V18, V19, V1a, V1b, V1c, V1d, V1e, V1f,
    V20(String), V21, V22, V23, V24, V25, V26, V27,
}

/// A one-byte tag with 16 values, 64 bytes; its drop glue is a jump table and stays out of line.
pub enum Value {
    A(Option<String>), B(Vec<String>), C(Vec<String>), D(String, String), E([u64; 7]), F(String), G(String), H(String),
    I(String), J(String), K(String), L(String), M(String), N(String), O(String), P(String),
}

/// A list of plain 88-byte rows or a map of plain 84-byte rows (alignment 4).
pub enum Listed { List(Vec<[u64; 11]>, u64), Map(BTreeMap<[u8; 20], [u32; 16]>) }

/// A word tag with two values and five words; an Option of it uses tag value 2.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tagged5 { A([u64; 5]), B([u64; 5]) }

/// A float ordered by its bits: negative values flipped, others with the sign bit set.
#[derive(Clone, Copy)]
pub struct Px(f64);
impl Px {
    fn key(self) -> u64 {
        let bits = self.0.to_bits();
        if bits & (1 << 63) != 0 { !bits } else { bits | (1 << 63) }
    }
}
impl PartialEq for Px { fn eq(&self, other: &Self) -> bool { self.key() == other.key() } }
impl Eq for Px {}
impl PartialOrd for Px { fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) } }
impl Ord for Px { fn cmp(&self, other: &Self) -> std::cmp::Ordering { self.key().cmp(&other.key()) } }

pub mod call {
    use super::*;
    pub fn iter_drop<T>(it: std::vec::IntoIter<T>) { drop(it) }
    pub fn iter_drop_again<T>(it: std::vec::IntoIter<T>) { black_box(1u8); drop(it) }
    pub fn ring_drop<T>(ring: VecDeque<T>) { drop(ring) }
    pub fn ring_remove<T>(ring: &mut VecDeque<T>, index: usize) -> Option<T> { ring.remove(index) }
    pub fn ring_remove_again<T>(ring: &mut VecDeque<T>, index: usize) -> Option<T> { black_box(1u8); ring.remove(index) }
    pub fn ring_drop_again<T>(ring: VecDeque<T>) { black_box(1u8); drop(ring) }
    pub fn tree_drop<K, V>(tree: BTreeMap<K, V>) { drop(tree) }
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
    pub fn set_from_keys<K: Ord>(keys: Vec<K>) -> std::collections::BTreeSet<K> { keys.into_iter().collect() }
    pub fn set_from_keys_again<K: Ord>(keys: Vec<K>) -> std::collections::BTreeSet<K> { black_box(1u8); keys.into_iter().collect() }
    pub fn tree_rows<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> { tree.into_iter().collect() }
    pub fn map_drop<K, V>(map: L1Map<K, V>) { drop(map) }
    pub fn map_get<'a, K: Ord, V>(map: &'a L1Map<K, V>, key: &K) -> Option<&'a V> { map.get(key) }
    pub fn map_get_mut<'a, K: Ord, V>(map: &'a mut L1Map<K, V>, key: &K) -> Option<&'a mut V> { map.get_mut(key) }
    pub fn map_insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> { map.insert(key, value) }
    pub fn ring_partition<V>(ring: &VecDeque<Pair<u64, V>>, key: &u64) -> usize { ring.partition_point(|row| row.0 < *key) }
    pub fn ring_partition_again<V>(ring: &VecDeque<Pair<u64, V>>, key: &u64) -> usize {
        black_box(1u8);
        ring.partition_point(|row| row.0 < *key)
    }
    pub fn map_remove<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> Option<V> { map.remove(key) }
}

macro_rules! iters { ($($t:ty),*) => { $(
    black_box(call::iter_drop::<$t> as *const ());
    black_box(call::iter_drop_again::<$t> as *const ());
)* } }
macro_rules! rings { ($($t:ty),*) => { $(
    black_box(call::ring_drop::<$t> as *const ());
    black_box(call::ring_drop_again::<$t> as *const ());
)* } }
macro_rules! trees { ($($k:ty => $v:ty),*) => { $(
    black_box(call::tree_drop::<$k, $v> as *const ());
    black_box(call::tree_rows::<$k, $v> as *const ());
    black_box(call::tree_insert::<$k, $v> as *const ());
    black_box(call::tree_from_rows::<$k, $v> as *const ());
    black_box(call::map_drop::<$k, $v> as *const ());
    black_box(call::map_get::<$k, $v> as *const ());
    black_box(call::map_get_mut::<$k, $v> as *const ());
    black_box(call::map_insert::<$k, $v> as *const ());
    black_box(call::map_remove::<$k, $v> as *const ());
)* } }

macro_rules! keyed { ($($v:ty),*) => { $(
    black_box(call::ring_partition::<$v> as *const ());
    black_box(call::ring_partition_again::<$v> as *const ());
)* } }

pub fn keep() {
    keyed!(Named, [u64; 11]);
    black_box(call::set_from_keys::<Tagged5> as *const ());
    black_box(call::set_from_keys_again::<Tagged5> as *const ());
    black_box(call::set_from_keys::<(Px, [u8; 20])> as *const ());
    black_box(call::set_from_keys_again::<(Px, [u8; 20])> as *const ());
    black_box(call::ring_remove::<Three<[u64; 4], Vec<[u64; 4]>, Large<22>>> as *const ());
    black_box(call::ring_remove_again::<Three<[u64; 4], Vec<[u64; 4]>, Large<22>>> as *const ());
    iters!(Pair<[u64; 2], Pair<Vec<[u64; 3]>, [u64; 8]>>, Three<[u64; 4], Vec<[u64; 4]>, Large<22>>, Entry88,
           Pair<[u64; 4], Act>, Pair<[u8; 32], Act>, Pair<[u32; 8], Act>, Body, Pair<Large<8>, Value>, Value, Large<8>);
    rings!(Pair<u64, Named>, Pair<String, Named>, Three<u64, String, Vec<[u64; 2]>>);
    trees!(() => Six, u64 => Named, String => Named, u64 => Listed, [u8; 20] => [u32; 16], Tagged5 => (), (Px, [u8; 20]) => ());
}
