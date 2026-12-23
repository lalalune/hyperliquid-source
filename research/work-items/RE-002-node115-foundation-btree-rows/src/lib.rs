//! Key and value layouts for B-tree code of node #115 (see README.md).
//!
//! Every type here is a stand-in for a size, a niche and a destructor shape. The names say nothing about the node's types.
//! rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
pub use l1_map::L1Map;
use l1_map::SMALL_CAPACITY_THRESHOLD;
use std::cmp::Ordering;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>(pub [u8; N]);

/// Declaration order is memory order in the numbered tuples.
#[repr(C)]
pub struct Two<A, B>(pub A, pub B);
#[repr(C)]
pub struct Three<A, B, C>(pub A, pub B, pub C);
#[repr(C)]
pub struct Four<A, B, C, D>(pub A, pub B, pub C, pub D);

/// Plain words with a destructor that is never inlined. It stands in for a field that the node drops by calling
/// a separate function; what that field really is, is not known.
pub struct OutOfLine<const N: usize>(pub [u64; N]);

impl<const N: usize> Drop for OutOfLine<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&self.0);
    }
}

/// A value whose first word has a capacity niche and whose own destructor is too large to inline.
#[repr(C)]
pub struct Large<const N: usize> {
    first: VecDeque<String>,
    a: OutOfLine<1>,
    b: OutOfLine<1>,
    c: OutOfLine<1>,
    d: OutOfLine<1>,
    e: OutOfLine<1>,
    f: OutOfLine<1>,
    g: OutOfLine<1>,
    h: OutOfLine<1>,
    i: OutOfLine<1>,
    j: OutOfLine<1>,
    k: OutOfLine<1>,
    l: OutOfLine<1>,
    rest: [u64; N],
}

/// 608 bytes: three vectors and two optional 176-byte values that share one destructor.
#[repr(C)]
pub struct Report {
    id: Option<u64>,
    head: [u64; 3],
    bytes: Vec<u8>,
    words: Vec<u64>,
    gap: u64,
    more: Vec<u64>,
    middle: [u64; 4],
    left: Option<Large<6>>,
    right: Option<Large<6>>,
    tail: [u64; 13],
}

/// A one-byte key made of three nested enums: tags 0 to 9, 10 to 17, and 18 or more.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Inner { A, B, C, D, E, F, G, H, I, J }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Middle { Inner(Inner), A, B, C, D, E, F, G, H }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outer { Middle(Middle), A, B, C }

/// 256-bit unsigned integer, least significant word first, compared by one borrowing subtraction.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Wide(pub [u64; 4]);

impl Ord for Wide {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        let (mut borrow, mut difference) = (false, 0);
        for (a, b) in self.0.iter().zip(&other.0) {
            let (word, first) = a.overflowing_sub(*b);
            let (word, second) = word.overflowing_sub(borrow as u64);
            borrow = first | second;
            difference |= word;
        }
        if difference == 0 {
            Ordering::Equal
        } else if borrow {
            Ordering::Less
        } else {
            Ordering::Greater
        }
    }
}

impl PartialOrd for Wide {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

const fn small_limit<K, V>() -> usize {
    if size_of::<(K, V)>() >= 272 { 0 } else { SMALL_CAPACITY_THRESHOLD }
}

/// The constructor of RE-001-node115-alt-l1map-bulk.
#[inline(never)]
pub fn from_unique_rows<K: Ord, V>(mut rows: Vec<(K, V)>) -> Option<L1Map<K, V>> {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    if rows.array_windows().any(|[a, b]| a.0 == b.0) {
        return None;
    }
    Some(if rows.len() > small_limit::<K, V>() {
        L1Map::Large(rows.into_iter().collect())
    } else {
        let mut ring: VecDeque<_> = rows.into();
        ring.shrink_to_fit();
        L1Map::Small(ring)
    })
}

pub mod call {
    use super::*;
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
        map.insert(key, value)
    }
    pub fn tree_insert<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: K, value: V) -> Option<V> {
        tree.insert(key, value)
    }
    pub fn collect<K: Ord, V>(rows: Vec<(K, V)>) -> BTreeMap<K, V> {
        rows.into_iter().collect()
    }
    pub fn into_next<K, V>(rows: &mut std::collections::btree_map::IntoIter<K, V>) -> Option<(K, V)> {
        rows.next()
    }
    pub fn into_count<K, V>(rows: std::collections::btree_map::IntoIter<K, V>) -> usize {
        rows.count()
    }
    pub fn retain<K: Ord, V>(tree: &mut BTreeMap<K, V>, keep: fn(&K, &mut V) -> bool) {
        tree.retain(keep)
    }
    pub fn remove<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<V> {
        tree.remove(key)
    }
    pub fn split_off<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> BTreeMap<K, V> {
        tree.split_off(key)
    }
    pub fn split_present<K: Ord, V>(tree: &mut BTreeMap<K, V>, key: &K) -> Option<BTreeMap<K, V>> {
        if tree.contains_key(key) { Some(tree.split_off(key)) } else { None }
    }
}

/// Emit every operation in the first list for every row in the second.
#[macro_export]
macro_rules! emit {
    ($ops:tt { $($key:ty => $value:ty;)* }) => {$( $crate::emit_row!($ops $key, $value); )*};
}

#[macro_export]
macro_rules! emit_row {
    ([$($op:ident)*] $key:ty, $value:ty) => {$( $crate::emit_one!($op $key, $value); )*};
}

#[macro_export]
macro_rules! emit_one {
    (insert $key:ty, $value:ty) => {
        std::hint::black_box($crate::call::insert::<$key, $value> as *const ());
        std::hint::black_box($crate::call::tree_insert::<$key, $value> as *const ());
    };
    (build $key:ty, $value:ty) => {
        std::hint::black_box($crate::from_unique_rows::<$key, $value> as *const ());
        std::hint::black_box($crate::call::collect::<$key, $value> as *const ());
    };
    (unique $key:ty, $value:ty) => {
        std::hint::black_box($crate::from_unique_rows::<$key, $value> as *const ());
    };
    (into_next $key:ty, $value:ty) => {
        std::hint::black_box($crate::call::into_next::<$key, $value> as *const ());
        std::hint::black_box($crate::call::into_count::<$key, $value> as *const ());
    };
    (split $key:ty, $value:ty) => {
        std::hint::black_box($crate::call::split_off::<$key, $value> as *const ());
        std::hint::black_box($crate::call::split_present::<$key, $value> as *const ());
    };
    ($op:ident $key:ty, $value:ty) => {
        std::hint::black_box($crate::call::$op::<$key, $value> as *const ());
    };
}
