//! Stand-in types with the layout, comparison and drop code of one BTreeMap record of node #115.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type H = [u8; 32];
pub type K = (u64, bool);
pub type V = BTreeSet<H>;
pub mod m_set {
    use super::*;
    pub fn x_set(m: BTreeSet<[u8; 20]>, n: &mut Vec<[u8; 20]>) {
        for k in m {
            n.push(k);
        }
    }
}
pub use m_set::x_set;
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
include!("../../../fill/f12_11_8.rs");
