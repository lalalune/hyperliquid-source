//! `BTreeMap` insertion and sorted construction for values that own heap data, compiled as a library.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

/// Declaration order is memory order in the numbered tuples.
#[repr(C)]
pub struct Two<A, B>(A, B);
#[repr(C)]
pub struct Three<A, B, C>(A, B, C);
#[repr(C)]
pub struct Four<A, B, C, D>(A, B, C, D);
#[repr(C)]
pub struct Five<A, B, C, D, E>(A, B, C, D, E);

/// Two plain cases and one that owns a map.
pub enum Choice { A(u64), B(u64), C(BTreeMap<u64, u64>) }

/// Plain words with a destructor that is never inlined. It stands in for a field that the node drops by calling
/// a separate function; what that field really is, is not known.
pub struct OutOfLine<const N: usize>([u64; N]);

impl<const N: usize> Drop for OutOfLine<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

/// A row with an out-of-line field.
type Item = Three<Option<u64>, OutOfLine<39>, Words<4>>;
/// 72 bytes: a vector of items, plain words, a shared string and one cell.
type Shared = Four<Vec<Item>, Words<4>, Arc<String>, Cell<[u64; 1]>>;

/// The compiler chooses the memory order here.
pub struct Described {
    name: String,
    note: Option<String>,
    parts: Vec<String>,
}

type Words<const N: usize> = [u64; N];
type Named<const N: usize> = Two<String, Words<N>>;
type Rows<const N: usize> = L1Map<u64, Words<N>>;
type NamedRows<const N: usize> = L1Map<u64, Named<N>>;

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

mod call {
    use super::*;
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        map.insert(key, value)
    }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> {
        tree.insert(key, value)
    }
    pub fn tree_from_rows<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
        rows.into_iter().collect()
    }
}

macro_rules! insert {
    ($($key:ty => $value:ty;)*) => {$(
        black_box(call::insert::<$key, $value> as *const ());
        black_box(call::tree_insert::<$key, $value> as *const ());
    )*};
}

macro_rules! build {
    ($($key:ty => $value:ty;)*) => {$(
        black_box(from_unique_rows::<$key, $value> as *const ());
        black_box(call::tree_from_rows::<$key, $value> as *const ());
    )*};
}

pub fn inserts() {
    insert! {
        Bytes<20> => Two<L1Map<u64, u64>, Words<24>>;
        Bytes<20> => Five<Choice, String, String, Rows<8>, Words<9>>;
        Bytes<32> => Four<Vec<Named<42>>, Words<4>, Arc<String>, Cell<u64>>;
        u64 => Three<Option<u64>, Words<5>, NamedRows<10>>;
        u64 => Three<Option<u64>, Rows<4>, BTreeSet<Bytes<20>>>;
        Bytes<4> => (Option<u64>, u64, u64, u64, u64);
        Bytes<32> => Two<(u64, u64), Shared>;
        Bytes<32> => Shared;
    }
}

pub fn builds() {
    build! {
        Bytes<20> => Three<String, Rows<3>, Words<3>>;
        u32 => Three<String, Rows<4>, u64>;
        u64 => Described;
        String => Described;
        String => Three<Rows<3>, NamedRows<8>, u64>;
        u64 => (Option<Vec<(u64, u64, u64)>>, u64);
        u64 => (u64, Option<Vec<(u64, u64, u64)>>);
        Bytes<32> => Shared;
        Bytes<32> => Two<(u64, u64), Shared>;
        Bytes<20> => Vec<Two<Option<u64>, OutOfLine<42>>>;
        (u32, u32, u32) => Vec<Two<Option<u64>, OutOfLine<39>>>;
    }
}

/// A 32-byte key of four words with derived order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key4([u64; 4]);

mod remove {
    use std::collections::BTreeMap;
    use std::collections::btree_map::Entry;
    pub fn tree_remove<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> { tree.remove(key) }
    pub fn take<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K) -> Option<(K, V)> {
        match m.entry(k) { Entry::Occupied(e) => Some(e.remove_entry()), _ => None }
    }
    pub fn take2<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K) -> Option<V> {
        match m.entry(k) { Entry::Occupied(e) => Some(e.remove()), _ => None }
    }
    pub fn first<K: Ord, V>(m: &mut BTreeMap<K, V>) -> Option<(K, V)> { m.pop_first() }
    pub fn keep_if<K: Ord, V>(m: &mut BTreeMap<K, V>, f: fn(&K) -> bool) { m.retain(|k, _| f(k)) }
}

macro_rules! remove {
    ($($key:ty => $value:ty;)*) => {$(
        insert! { $key => $value; }
        build! { $key => $value; }
        black_box(remove::tree_remove::<$key, $value> as *const ());
        black_box(remove::take::<$key, $value> as *const ());
        black_box(remove::take2::<$key, $value> as *const ());
        black_box(remove::first::<$key, $value> as *const ());
        black_box(remove::keep_if::<$key, $value> as *const ());
    )*};
}

/// Values that hold a set of one-byte keys at offset 8: removal from the tree and the vacant-entry insert.
pub fn removals() {
    remove! {
        Bytes<32> => Three<u64, BTreeSet<u8>, Words<4>>;
        Bytes<32> => Three<Option<u64>, BTreeSet<u8>, Words<4>>;
        Bytes<32> => Three<u64, BTreeSet<u8>, Bytes<32>>;
        Key4 => Three<u64, BTreeSet<u8>, Words<4>>;
        Key4 => Three<Option<u64>, BTreeSet<u8>, Words<4>>;
        Key4 => Three<u64, BTreeSet<u8>, Bytes<32>>;
        Bytes<32> => Four<u64, BTreeSet<u8>, Words<3>, bool>;
        u64 => Three<Option<u64>, Words<5>, NamedRows<10>>;
    }
}

pub fn keep() {
    black_box(removals as *const ());
    black_box(inserts as *const ());
    black_box(builds as *const ());
}
