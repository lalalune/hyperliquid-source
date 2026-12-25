//! Stand-in types with the layout, comparison and drop code of one BTreeMap record of node #115.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type U = [u8; 20];
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Low { A, B, C, D, E, F, G, H }
/// 23 byte values: 0 to 7 belong to the last variant, 8 to 22 are the plain ones.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind { A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P(Low) }
pub type K = Kind;
pub type V = BTreeSet<U>;
pub mod m_set {
    use super::*;
    pub fn x_set(m: BTreeSet<U>, n: &mut Vec<U>) {
        for k in m {
            n.push(k);
        }
    }
}
pub use m_set::x_set;
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
include!("../../../fill/f0_14_2.rs");
