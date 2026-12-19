//! Key and value layouts read from node 115 VacantEntry::insert_entry code, built under several codegen-unit counts
//! (rebuild.py BUILDS). The types are layout stand-ins.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::collections::BTreeMap;
use std::hint::black_box;

/// Declaration order is memory order.
#[repr(C)]
pub struct P2<A, B>(A, B);
#[repr(C)]
pub struct P3<A, B, C>(A, B, C);

pub mod call {
    use super::*;
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
    pub fn tree_insert_again<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { black_box(1u8); tree.insert(key, value) }
    pub fn value_drop<V>(value: V) { drop(value) }
}

macro_rules! trees { ($($k:ty => $v:ty),*) => { $(
    black_box(call::tree_insert::<$k, $v> as *const ());
    black_box(call::tree_insert_again::<$k, $v> as *const ());
    black_box(call::value_drop::<$v> as *const ());
)* } }

type Map = BTreeMap<u64, u64>;

pub fn keep() {
    trees!(u64 => P2<Vec<[u64; 3]>, u64>,
           u64 => P3<[u64; 10], String, [u64; 3]>,
           [u64; 2] => P3<Map, Vec<String>, u64>,
           [u64; 4] => P2<[u64; 2], P3<Map, Vec<String>, Vec<String>>>,
           () => P2<Map, [u64; 2]>,
           i64 => P2<Option<Vec<[u64; 3]>>, u64>,
           [i64; 2] => P3<Map, Vec<String>, u64>,
           [i64; 4] => ([u64; 2], P3<Map, Vec<String>, Vec<String>>),
           [u8; 0] => P2<Vec<String>, [u64; 2]>,
           [u16; 0] => P2<Vec<String>, Vec<u8>>,
           [u32; 0] => P2<String, [u64; 2]>,
           [i32; 0] => P2<Vec<Vec<String>>, [u64; 2]>,
           [i16; 0] => P3<u64, Vec<String>, u64>,
           [u64; 0] => P2<[u64; 2], Vec<String>>,
           [i8; 0] => P2<Option<Vec<String>>, [u64; 2]>,
           (u64, bool) => P3<Map, Vec<String>, u64>,
           (u64, char) => P3<Map, Vec<String>, u64>,
           (u64, u8) => P3<Map, Vec<String>, u64>,
           (u64, std::cmp::Ordering) => P3<Map, Vec<String>, u64>,
           [char; 0] => P3<Option<Box<dyn Fn()>>, [u64; 29], Vec<u8>>,
           [u64; 4] => P3<Option<Box<dyn Fn()>>, [u64; 42], Vec<u8>>,
           u64 => P3<[u64; 2], String, [u64; 10]>,
           [u8; 0] => P2<Option<Vec<Map>>, [u64; 2]>);
}
