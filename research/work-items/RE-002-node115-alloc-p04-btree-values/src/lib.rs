//! The probe crate of RE-002-node115-btree-owned-values plus three insertion layouts (see README.md).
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
    pub fn tree_retain<K: Ord, V>(tree: &mut BTreeMap<K, V>, keep: fn(&K, &mut V) -> bool) {
        tree.retain(keep)
    }
    pub fn tree_entry<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> *mut V {
        tree.entry(key).or_insert(value)
    }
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
        u64 => Five<Option<u64>, OutOfLine<20>, OutOfLine<20>, OutOfLine<20>, OutOfLine<14>>;
        Bytes<20> => Five<Vec<u64>, OutOfLine<5>, OutOfLine<5>, OutOfLine<5>, OutOfLine<4>>;
        Bytes<20> => Two<tokio::sync::mpsc::Sender<u64>, [u32; 2]>;
        u8 => Five<Option<u64>, OutOfLine<20>, OutOfLine<20>, OutOfLine<20>, OutOfLine<14>>;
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

/// Entry and retain callers for the sender row, so that insertion and removal stay separate functions as in the node,
/// and a retain caller for a u64 key with a 0x30-byte value that holds an L1Map.
pub fn entries() {
    black_box(call::tree_entry::<Bytes<20>, Two<tokio::sync::mpsc::Sender<u64>, [u32; 2]>> as *const ());
    black_box(call::tree_retain::<Bytes<20>, Two<tokio::sync::mpsc::Sender<u64>, [u32; 2]>> as *const ());
    black_box(call::tree_retain::<u64, Two<L1Map<u64, Words<3>>, Words<2>>> as *const ());
}

pub fn keep() {
    black_box(inserts as *const ());
    black_box(builds as *const ());
    black_box(entries as *const ());
}
