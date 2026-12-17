//! `L1Map` construction from unordered rows, for 43 row layouts. The types are layout stand-ins.
//! This is a library on purpose: rustc exports the `#[inline(never)]` sort from library crates only,
//! and the node calls that sort through the GOT. rebuild.py says which functions equal which node windows.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-insert/src/l1_map.rs"]
mod l1_map;
use l1_map::{L1Map, SMALL_CAPACITY_THRESHOLD};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::num::NonZeroU64;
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

/// Sort the rows, refuse duplicate keys, and pick the ring or the tree by length.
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

macro_rules! keep_layouts {
    ($($key:ty => $value:ty;)*) => {
        pub fn keep() {
            $(black_box(from_unique_rows::<$key, $value> as *const ());)*
        }
    };
}

keep_layouts! {
    u64 => Pair<Option<u32>, [u64; 7]>;
    u64 => L1Map<u64, L1Map<u64, u64>>;
    u64 => Pair<Option<u64>, [u64; 20]>;
    u64 => Option<Words<5>>;
    u64 => (String, String, String);
    u32 => Pair<NonZeroU64, u64>;
    u32 => &'static u64;
    u32 => (String, String);
    u32 => Pair<u64, bool>;
    u32 => (Words<3>, bool);
    Bytes<20> => AddressChoice;
    Bytes<20> => Pair<AddressChoice, u32>;
    Bytes<20> => Arc<String>;
    Bytes<20> => [u8; 1];
    Bytes<20> => [u8; 12];
    Bytes<20> => [u8; 2];
    Bytes<20> => [u8; 4];
    Bytes<20> => BTreeMap<u64, u64>;
    Bytes<20> => L1Map<u64, L1Map<u64, u64>>;
    Bytes<20> => Option<Words<5>>;
    Bytes<20> => [u32; 9];
    Bytes<20> => &'static u64;
    Bytes<20> => String;
    Bytes<20> => Pair<u64, bool>;
    Bytes<20> => Pair<Option<u64>, [u64; 7]>;
    Bytes<20> => ();
    Bytes<16> => BTreeMap<u64, u64>;
    Bytes<16> => f64;
    Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>);
    Bytes<16> => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    Bytes<32> => Arc<String>;
    Bytes<32> => [u8; 1];
    Bytes<32> => Pair<Option<u64>, [u64; 7]>;
    Bytes<32> => ();
    String => Pair<[u8; 8], bool>;
    String => Option<String>;
    String => Option<Words<5>>;
    String => u64;
    String => Words<3>;
    (Bytes<20>, Bytes<20>) => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    Three => Pair<AddressChoice, u32>;
    Three => (L1Map<u64, u64>, L1Map<u64, u64>, L1Map<u64, u64>);
    (Bytes<20>, bool) => &'static u64;
}
