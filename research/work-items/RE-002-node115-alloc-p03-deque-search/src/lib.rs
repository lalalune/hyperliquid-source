//! Row layouts read from node 115 `VecDeque` search code (`partition_point`, `binary_search_by`). The row types are layout stand-ins.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[path = "../../RE-001-node115-alt-l1map-rows/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::collections::VecDeque;
use std::hint::black_box;
pub use ruint::Uint;

pub type U256 = Uint<256, 4>;

pub mod rows {
    use super::*;
    pub fn get<'a, K: Ord, V>(map: &'a L1Map<K, V>, key: &K) -> Option<&'a V> { map.get(key) }
    pub fn get_mut<'a, K: Ord, V>(map: &'a mut L1Map<K, V>, key: &K) -> Option<&'a mut V> { map.get_mut(key) }
    pub fn insert<K: Ord, V>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> { map.insert(key, value) }
    pub fn remove<K: Ord, V>(map: &mut L1Map<K, V>, key: &K) -> Option<V> { map.remove(key) }
    pub fn below<V>(queue: &VecDeque<(U256, V)>, key: &U256) -> usize { queue.partition_point(|(k, _)| k < key) }
}

pub fn keep() {
    black_box(rows::get::<[u8; 4], [u64; 6]> as *const ());
    black_box(rows::get_mut::<[u8; 4], [u64; 6]> as *const ());
    black_box(rows::insert::<[u8; 4], [u64; 6]> as *const ());
    black_box(rows::remove::<[u8; 4], [u64; 6]> as *const ());
    black_box(rows::below::<[u64; 4]> as *const ());
}
