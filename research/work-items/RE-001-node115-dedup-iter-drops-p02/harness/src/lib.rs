//! `L1Map` construction, insertion and removal for 100 key and value layouts, compiled as a library.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair<A, B>(A, B);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AddressChoice { A(Bytes<20>), B(Bytes<20>), C }

/// One byte, three ordered values.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Three { A, B, C }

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

/// Callers. Each map method has two or more, so that it stays a separate function.
mod call {
    use super::*;
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> { map.insert(key, value) }
    pub fn insert_again<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        black_box(1u8);
        map.insert(key, value)
    }
    pub fn replace<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> { map.insert_in_place(key, value) }
    pub fn replace_again<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        black_box(1u8);
        map.insert_in_place(key, value)
    }
    pub fn entry<const N: u8, K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V, next: V) {
        black_box(N);
        *map.entry(key).or_insert(value) = next;
    }
    pub fn remove<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> Option<V> { map.remove(key) }
    pub fn remove_again<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) { black_box(map.remove(key)); }
    pub fn has<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> bool { map.get_mut(key).is_some() }
    pub fn get_mut<'a, K: Ord, V>(map: &'a mut L1Map<K, V>, key: &K) -> Option<&'a mut V> {
        black_box(1u8);
        map.get_mut(key)
    }
    pub fn get<'a, K: Ord, V>(map: &'a L1Map<K, V>, key: &K) -> Option<&'a V> { map.get(key) }
    pub fn discard<K, V>(map: L1Map<K, V>) { drop(map) }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> { tree.insert(key, value) }
    pub fn tree_remove<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> { tree.remove(key) }
    pub fn tree_rows<K, V>(tree: BTreeMap<K, V>) -> Vec<(K, V)> { tree.into_iter().collect() }
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> { rows.into_iter().collect() }
    pub fn ring_rows<K, V>(ring: VecDeque<(K, V)>) -> Vec<(K, V)> { ring.into_iter().collect() }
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

constructions! {
    Bytes<20> => Pair<L1Map<u64, Words<11>>, [u64; 24]>;
    Bytes<32> => Pair<Vec<String>, Pair<[u64; 4], Pair<Arc<String>, u64>>>;
    Bytes<48> => Pair<Vec<String>, Pair<[u64; 4], Pair<Arc<String>, u64>>>;
    String => Pair<Vec<Pair<[u64; 4], Pair<String, [u64; 11]>>>, [u64; 11]>;
    u64 => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 12]>;
    u64 => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 6]>;
    u64 => Pair<(String, L1Map<u64, u64>), [u64; 20]>;
    u64 => Pair<(String, L1Map<u64, u64>), [u64; 2]>;
    u64 => Pair<(String, String), [u64; 8]>;
    u64 => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 12]>;
    u64 => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 2]>;
    u64 => Pair<Option<String>, [u64; 1]>;
    u64 => Pair<[u64; 1], String>;
    u32 => Pair<(String, L1Map<u64, u64>), [u64; 1]>;
    u32 => Pair<String, [u64; 1]>;
    u16 => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 8]>;
    u16 => Pair<BTreeMap<u64, u64>, [u64; 4]>;
    Bytes<20> => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 14]>;
    Bytes<20> => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 7]>;
    Bytes<20> => Pair<(String, L1Map<u64, u64>), [u64; 3]>;
    Bytes<20> => Pair<(String, String), [u64; 5]>;
    Bytes<20> => Pair<(String, String), [u64; 8]>;
    Bytes<20> => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 1]>;
    Bytes<20> => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 24]>;
    Bytes<20> => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 3]>;
    Bytes<20> => Pair<Option<String>, [u64; 2]>;
    Bytes<16> => Pair<(L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>), [u64; 27]>;
    Bytes<16> => Pair<(String, L1Map<u64, u64>), [u64; 29]>;
    Bytes<16> => Pair<(String, L1Map<u64, u64>), [u64; 3]>;
    Bytes<16> => Pair<(String, String), [u64; 13]>;
    Bytes<16> => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 3]>;
    Bytes<16> => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 5]>;
    Bytes<32> => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 0]>;
    Bytes<32> => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 1]>;
    Bytes<32> => Pair<(String, L1Map<u64, u64>), [u64; 2]>;
    Bytes<32> => Pair<(String, L1Map<u64, u64>), [u64; 9]>;
    String => (Vec<u64>, u64);
    String => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 1]>;
    String => Pair<(L1Map<u64, u64>, L1Map<u64, u64>), [u64; 8]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 11]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 13]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 14]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 15]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 19]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 25]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 27]>;
    String => Pair<L1Map<u64, L1Map<u64, u64>>, [u64; 29]>;
    String => Pair<Option<String>, [u64; 3]>;
    (Bytes<20>, Bytes<20>) => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
}

insertions! {
    u64 => (Bytes<20>, u64);
    u64 => (L1Map<u64, u64>, Words<2>);
    u64 => (L1Map<u64, u64>, u64);
    u64 => Bytes<16>;
    u64 => BTreeSet<Bytes<20>>;
    u64 => Pair<Bytes<20>, u32>;
    u64 => Pair<Pair<[u64; 4], Pair<u16, bool>>, [u64; 8]>;
    u64 => Pair<NonZeroU32, [u32; 2]>;
    u64 => Pair<Option<u64>, [u64; 20]>;
    u64 => Pair<u64, Pair<bool, [u64; 9]>>;
    u64 => Three;
    u64 => L1Map<Bytes<20>, u64>;
    u64 => Option<f64>;
    u64 => String;
    u64 => Words<9>;
    u64 => bool;
    u64 => u64;
    u32 => (Words<3>, bool);
    u32 => (u64, bool);
    u32 => Option<Words<5>>;
    u32 => String;
    Bytes<20> => ();
    Bytes<20> => (Bytes<20>, u64);
    Bytes<20> => (L1Map<u64, u64>, L1Map<u64, u64>);
    Bytes<20> => (String, Words<8>);
    Bytes<20> => (u64, bool);
    Bytes<20> => AddressChoice;
    Bytes<20> => BTreeMap<u64, u64>;
    Bytes<20> => Pair<NonZeroU32, [u32; 2]>;
    Bytes<20> => Pair<Option<u32>, [u64; 7]>;
    Bytes<20> => Pair<Option<u64>, [u64; 11]>;
    Bytes<20> => L1Map<Bytes<20>, u64>;
    Bytes<20> => Option<NonZeroU64>;
    Bytes<20> => String;
    Bytes<20> => Words<3>;
    Bytes<20> => Words<9>;
    Bytes<20> => bool;
    Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    Bytes<16> => NonZeroU64;
    Bytes<16> => String;
    (Bytes<20>, u64) => Arc<String>;
    (Bytes<20>, u64) => Pair<NonZeroU32, [u32; 2]>;
    (Bytes<20>, u64) => Words<9>;
    Three => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    Three => Vec<u64>;
}

removals! {
    u64 => BTreeMap<u64, u64>;
    u64 => Pair<NonZeroU32, u32>;
    Bytes<32> => ();
    Bytes<32> => (L1Map<u64, u64>, Words<4>);
    Bytes<32> => Arc<String>;
    String => Bytes<20>;
    String => Three;
    String => Option<String>;
    String => Words<14>;
    String => u64;
}


pub struct Big91([String; 14], u64);
pub struct S91 { v: Vec<Pair<[u64; 2], Big91>>, w: [u64; 4] }
pub struct V91 { a: Arc<String>, s: S91, x: u64 }
const _: () = assert!(core::mem::offset_of!(V91, s) == 0 && core::mem::offset_of!(V91, a) == 0x38 && size_of::<V91>() == 0x48 && size_of::<Pair<[u64; 2], Big91>>() == 0x168);
/// Second consumer of the map type inside the 244-byte drop; with it, that drop inlines BTreeMap::drop as node 115 does.
#[inline(never)]
pub fn collect_words11(m: BTreeMap<u32, Words<11>>) -> Vec<(u32, Words<11>)> {
    m.into_iter().collect()
}
pub fn keep() {
    black_box(core::ptr::drop_in_place::<std::iter::Peekable<std::vec::IntoIter<(Bytes<32>, V91)>>> as *const ());
    black_box(core::ptr::drop_in_place::<std::iter::Peekable<std::vec::IntoIter<(Bytes<48>, V91)>>> as *const ());
    black_box(core::ptr::drop_in_place::<std::iter::Peekable<std::vec::IntoIter<(Bytes<20>, Pair<L1Map<u32, Words<11>>, [u64; 24]>)>>> as *const ());
    black_box(core::ptr::drop_in_place::<std::iter::Peekable<std::vec::IntoIter<(Bytes<32>, Pair<Vec<String>, Pair<[u64; 4], Pair<Arc<String>, u64>>>)>>> as *const ());
    black_box(core::ptr::drop_in_place::<std::iter::Peekable<std::vec::IntoIter<(Bytes<48>, Pair<Vec<String>, Pair<[u64; 4], Pair<Arc<String>, u64>>>)>>> as *const ());
    black_box(core::ptr::drop_in_place::<std::iter::Peekable<std::vec::IntoIter<(String, Pair<Vec<Pair<[u64; 4], Pair<String, [u64; 11]>>>, [u64; 11]>)>>> as *const ());
    black_box(core::ptr::drop_in_place::<(String, Pair<Vec<Pair<[u64; 4], Pair<String, [u64; 11]>>>, [u64; 11]>)> as *const ());
    keep_constructions();
    keep_insertions();
    keep_removals();
}
