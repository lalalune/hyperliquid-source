// SPDX-License-Identifier: MIT
// Adapted from RE-001-node115-l1map-word-collector/rows.rs.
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
        entries.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        Self::from_sorted(entries)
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
#[cfg(word)]
pub type Key = u64;
#[cfg(word)]
pub type Value = f64;
#[cfg(wide)]
pub type Key = u64;
#[cfg(wide)]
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
#[cfg(addr)]
pub type Key = [u8; 20];
// Only the discriminant, nesting and ownership layout are modeled.
#[cfg(addr)]
pub enum Value {
    Empty,
    Absent,
    Full(String, Vec<(Hybrid<u64, [u64; 3]>, [u64; 7])>, u64),
}
// An out-of-line generic caller makes from_rows internal in this CGU.
impl<K: Ord, V> Hybrid<K, V> {
    #[inline(never)]
    pub fn consume(rows: Vec<(K, V)>) -> Self {
        Self::from_rows(rows)
    }
}
// SPDX-License-Identifier: MIT
#[inline(never)]
pub fn tree(entries: Vec<(Key, Value)>) -> BTreeMap<Key, Value> {
    entries.into_iter().collect()
}

#[cfg(boxed)]
#[inline(never)]
pub fn destroy(v: Box<[(Key, Value)]>) {
    drop(v)
}

/// # Safety
/// p must be an initialized slice owned exclusively by the caller.
/// The caller must not drop those elements again.
#[cfg(slice)]
#[inline(never)]
pub unsafe fn destroy(p: *mut [(Key, Value)]) {
    unsafe { std::ptr::drop_in_place(p) }
}
