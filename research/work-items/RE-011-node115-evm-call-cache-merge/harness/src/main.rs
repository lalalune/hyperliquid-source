// MIT. Node #115 0x3bca9b0: move every row of one hybrid map into another.
#[cfg(not(feature = "run"))]
mod jem_shim;
#[cfg(feature = "run")]
mod run;

use bytes::Bytes;
use std::collections::{btree_map, vec_deque, BTreeMap, VecDeque};
use std::hint::black_box;

#[cfg(not(feature = "run"))]
#[global_allocator]
static GLOBAL: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// 40-byte key: input bytes, then one word.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Input(Bytes, u64);
/// 48-byte value with a word-sized tag. Only variant 0 owns anything.
#[derive(PartialEq, Debug)]
pub enum Outcome {
    Ok { gas_used: u64, bytes: Bytes },
    OutOfGas,
    Error,
    UnexpectedError,
}

/// Sorted rows while small, a tree when large.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    /// Stand-in for 0x3cda570. The node's function also switches between the two forms.
    #[inline(never)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            Self::Small(rows) => match rows.binary_search_by(|row| row.0.cmp(&key)) {
                Ok(at) => Some(std::mem::replace(&mut rows[at].1, value)),
                Err(at) => {
                    rows.insert(at, (key, value));
                    None
                }
            },
            Self::Large(tree) => tree.insert(key, value),
        }
    }
}

pub enum IntoIter<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoIter<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<(K, V)> {
        match self {
            Self::Small(rows) => rows.next(),
            Self::Large(tree) => tree.next(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoIter<K, V>;
    fn into_iter(self) -> IntoIter<K, V> {
        match self {
            Self::Small(rows) => IntoIter::Small(rows.into_iter()),
            Self::Large(tree) => IntoIter::Large(tree.into_iter()),
        }
    }
}

/// Later rows replace earlier ones with the same key.
#[inline(never)]
pub fn merge(cache: &mut L1Map<Input, Outcome>, newer: L1Map<Input, Outcome>) {
    for (input, outcome) in newer {
        cache.insert(input, outcome);
    }
}

fn main() {
    black_box(merge as *const ());
    #[cfg(feature = "run")]
    run::check();
}
