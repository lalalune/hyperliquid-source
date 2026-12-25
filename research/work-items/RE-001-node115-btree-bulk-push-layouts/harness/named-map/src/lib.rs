//! Stand-in types with the layout, comparison and drop code of one BTreeMap record of node #115.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
/// Small ring or large tree.
pub enum L1<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub type U = [u8; 20];
pub type H = [u8; 32];
pub type W<const N: usize> = [u64; N];
#[repr(C)]
pub struct S2<A, B>(A, B);
pub type K = H;
pub type V = S2<(String, String, L1<U, W<2>>), W<6>>;
pub mod m_set {
    use super::*;
    pub fn x_set(m: BTreeSet<U>, n: &mut Vec<U>) {
        for k in m {
            n.push(k);
        }
    }
}
pub use m_set::x_set;
pub mod m_map {
    use super::*;
    pub fn x_map(m: BTreeMap<U, W<2>>, n: &mut Vec<(U, W<2>)>) {
        for k in m {
            n.push(k);
        }
    }
}
pub use m_map::x_map;
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
include!("../../../fill/f12_20_30.rs");
