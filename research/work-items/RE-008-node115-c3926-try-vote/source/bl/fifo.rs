//! A map that forgets its oldest keys.
use crate::l1_map::{L1Map, L1Set};
use std::collections::VecDeque;
#[repr(C)]
pub struct Fifo<K, V> { pub order: VecDeque<K>, pub map: L1Map<K, V>, pub limit: usize, pub flag: bool }
impl<K: Ord, V> Fifo<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> { self.map.get(key) }
    pub fn contains(&self, key: &K) -> bool { self.map.contains_key(key) }
}

/// A set that forgets its oldest keys.
#[repr(C)]
pub struct FifoSet<K> { pub order: VecDeque<K>, pub set: L1Set<K>, pub limit: usize, pub flag: bool }
impl<K: Ord> FifoSet<K> {
    pub fn contains(&self, key: &K) -> bool { self.set.contains(key) }
}

/// Weight that keeps this module in a codegen unit of its own.
pub fn weight<const N: u64>(mut x: u64) -> u64 { weigh!(x, N); x }
