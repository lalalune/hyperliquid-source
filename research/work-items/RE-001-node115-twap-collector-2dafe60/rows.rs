// SPDX-License-Identifier: MIT
// Adapted from RE-001-node115-last-row-2db01c0/rows.rs.
use std::collections::{BTreeMap, VecDeque};
pub enum Hybrid<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Hybrid<K, V> {
    fn from_sorted(entries: Vec<(K, V)>) -> Self {
        if entries.len() > 64 {
            Self::Tree(entries.into_iter().collect())
        } else {
            let mut ring = VecDeque::from(entries);
            ring.shrink_to_fit();
            Self::Ring(ring)
        }
    }
}
impl<K: Ord, V> Hybrid<K, V> {
    #[inline(never)]
    pub fn from_rows(mut entries: Vec<(K, V)>) -> Self {
        sort_rows(&mut entries);
        entries.dedup_by(Self::replace);
        Self::from_sorted(entries)
    }
    #[inline(always)]
    fn replace(a: &mut (K, V), b: &mut (K, V)) -> bool {
        if a.0 == b.0 {
            std::mem::swap(a, b);
            true
        } else {
            false
        }
    }
}
#[inline(never)]
// Keep a second user of the same stable sort in the upstream crate.
#[cfg(shared)]
pub fn shared_sort(entries: Vec<(Key, Value)>) -> Hybrid<Key, Value> {
    let mut entries = entries;
    sort_rows(&mut entries);
    Hybrid::Ring(entries.into())
}
#[inline]
fn sort_rows<K: Ord, V>(entries: &mut [(K, V)]) {
    entries.sort_by(|a, b| a.0.cmp(&b.0));
}
pub type Key = u64;
#[repr(C)]
pub struct Value {
    stop: Option<f64>,
    coin: String,
    trigger: Option<f64>,
    sz: f64,
    filled: f64,
    ntl: f64,
    minutes: u64,
    timestamp: u64,
    user: [u8; 20],
    side: bool,
    reduce: bool,
    random: bool,
}
// An out-of-line generic caller makes from_rows internal in this CGU.
impl<K: Ord, V> Hybrid<K, V> {
    #[inline(never)]
    pub fn dedup_only(entries: &mut Vec<(K, V)>) {
        entries.dedup_by(Self::replace);
    }
    #[inline(never)]
    pub fn consume(rows: Vec<(K, V)>) -> Self {
        Self::from_rows(rows)
    }
}
