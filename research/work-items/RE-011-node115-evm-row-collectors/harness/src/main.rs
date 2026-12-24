// MIT. Node #115 0x3d6bc30 and 0x3d6ff90: vectors collected from a borrowed hybrid map.
#[cfg(not(feature = "run"))]
mod jem_shim;
#[cfg(feature = "run")]
mod run;

use chrono::NaiveDateTime;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Rows in a sorted ring while there are few, in a tree otherwise (`src/node115-base/src/l1_map.rs`).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);

    // No `#[inline]`: this is imported into the collector's codegen unit, which leaves the tree's own `next`
    // below the import limit, as in the node.
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Large(rows) => rows.next(),
            Self::Small(rows) => rows.next().map(|(key, value)| (key, value)),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Small(rows) => rows.size_hint(),
            Self::Large(rows) => rows.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            Self::Small(rows) => Iter::Small(rows.iter()),
            Self::Large(rows) => Iter::Large(rows.iter()),
        }
    }
}

/// 160-byte value under an 8-byte key; only the size is known here.
pub struct Row([u64; 20]);
/// 112-byte output that starts with a string.
pub struct Output {
    text: String,
    words: [u64; 11],
}
pub type Address = [u8; 20];
pub struct Stamped {
    value: u64,
    time: NaiveDateTime,
}

/// The node's filter is 0x4353990. This placeholder only has to stay out of line.
macro_rules! opaque {
    ($a:ident $b:ident $k:ident $v:ident: $($n:literal)*) => {
        $(black_box(($a, $b, $k, $v, $n)); black_box(($b, $v, $n)); black_box(($a, $v, $n, $k)); black_box(($v, $n));)*
    };
}
#[inline(always)]
fn collect_filtered<'a>(map: &'a L1Map<u64, Row>, a: &'a u64, b: &'a u64) -> Vec<Output> {
    map.iter()
        .filter_map(|(key, value)| {
            opaque!(a b key value: 0 1 2 3 4 5 6 7 8 9 10 11);
            if value.0[0] % 2 == *a {
                return None;
            }
            opaque!(a b key value: 0 1 2 3 4 5 6 7 8 9 10 11);
            if value.0[1] == *b {
                return None;
            }
            Some(Output { text: String::with_capacity(black_box(3)), words: black_box([*key; 11]) })
        })
        .collect()
}
#[inline(always)]
fn collect_times(map: &L1Map<Address, Stamped>) -> Vec<(u64, u64, Address)> {
    map.iter()
        .map(|(who, row)| (row.value, row.time.and_utc().timestamp_millis().max(0) as u64, *who))
        .collect()
}

// Two callers each, so that the collectors stay out of line.
#[inline(never)]
pub fn filtered(map: &L1Map<u64, Row>, a: &u64, b: &u64) -> Vec<Output> {
    collect_filtered(map, a, b)
}
#[inline(never)]
pub fn filtered_again(map: &L1Map<u64, Row>, a: &u64, b: &u64) -> Vec<Output> {
    black_box(2);
    collect_filtered(map, a, b)
}
#[inline(never)]
pub fn times(map: &L1Map<Address, Stamped>) -> Vec<(u64, u64, Address)> {
    collect_times(map)
}
#[inline(never)]
pub fn times_again(map: &L1Map<Address, Stamped>) -> Vec<(u64, u64, Address)> {
    black_box(1);
    collect_times(map)
}
/// Other users of the shared reserve helper keep its size and alignment arguments.
#[inline(never)]
pub fn sized(n: usize) -> (Vec<u8>, Vec<u16>, Vec<u32>, Vec<u128>) {
    (Vec::with_capacity(n), Vec::with_capacity(n + 1), Vec::with_capacity(n + 2), Vec::with_capacity(n + 3))
}
/// Other users of the iterators.
pub mod walk {
    use super::*;
    #[inline(never)]
    pub fn rows(map: &L1Map<u64, Row>) {
        for row in map.iter() {
            black_box(row);
        }
    }
    #[inline(never)]
    pub fn stamps(map: &L1Map<Address, Stamped>) {
        for row in map.iter() {
            black_box(row);
        }
    }
    #[inline(never)]
    pub fn row_tree(map: &BTreeMap<u64, Row>) {
        for row in map.iter() {
            black_box(row);
        }
        for row in map.iter() {
            black_box((1, row));
        }
    }
    #[inline(never)]
    pub fn stamp_tree(map: &BTreeMap<Address, Stamped>) {
        for row in map.iter() {
            black_box(row);
        }
        for row in map.iter() {
            black_box((1, row));
        }
    }
}

fn main() {
    black_box(walk::rows as *const ());
    black_box(walk::stamps as *const ());
    black_box(walk::row_tree as *const ());
    black_box(walk::stamp_tree as *const ());
    black_box(filtered as *const ());
    black_box(filtered_again as *const ());
    black_box(times as *const ());
    black_box(times_again as *const ());
    black_box(sized as *const ());
    #[cfg(feature = "run")]
    run::check();
}
