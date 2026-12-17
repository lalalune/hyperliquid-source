//! `L1Map` construction for values that own nested maps, strings and vectors, compiled as a library.
//! The types are layout stand-ins. rebuild.py says which emitted functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Bytes<const N: usize>([u8; N]);

#[derive(Clone, Copy)]
pub struct Words<const N: usize>([u64; N]);

/// Declaration order is memory order.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pair<A, B>(A, B);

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

type Plain = L1Map<u64, u64>;
/// A map from 20-byte keys to `N` plain 32-bit words.
type ByAddress<const N: usize> = L1Map<Bytes<20>, [u32; N]>;

macro_rules! constructions {
    ($($key:ty => $value:ty;)*) => {
        pub fn keep_constructions() {
            $(black_box(from_unique_rows::<$key, $value> as *const ());)*
        }
    };
}

constructions! {
    Bytes<20> => ByAddress<7>;
    Bytes<20> => ByAddress<19>;
    Bytes<20> => ByAddress<23>;
    Bytes<20> => (ByAddress<7>, [u64; 1]);
    Bytes<16> => (ByAddress<7>, [u64; 3]);
    u8 => (ByAddress<3>, [u64; 2]);
    Bytes<20> => Vec<[u64; 2]>;
    Bytes<20> => Box<dyn Fn()>;
    Bytes<32> => (Plain, Plain, Plain, Plain);
    u8 => Pair<[u64; 2], Pair<Option<String>, [u64; 1]>>;
    u64 => Pair<[u64; 5], Pair<(Plain, Plain), [u64; 1]>>;
    String => Pair<[u64; 10], L1Map<u64, Plain>>;
    String => Pair<[u64; 7], L1Map<u64, Plain>>;
    String => Pair<[u64; 2], Pair<Option<String>, [u64; 1]>>;
    String => Vec<[u64; 2]>;
    String => Option<String>;
    u16 => Pair<BTreeMap<u64, u64>, [u64; 4]>;
}

pub fn keep() {
    keep_constructions();
}
