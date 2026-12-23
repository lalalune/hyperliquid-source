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
pub struct S3<A, B, C>(A, B, C);
pub type X = L1<U, W<9>>;
#[repr(C)]
pub struct Front(X, W<9>, L1<U, W<10>>);
#[repr(C)]
pub struct Detail(Front, u64, Option<X>);
pub enum Outer { Full(Detail), Short(X) }
pub type K = H;
pub type V = S3<Vec<H>, Outer, W<22>>;
pub mod m_set {
    use super::*;
    pub fn x_set(m: BTreeSet<U>, n: &mut Vec<U>) {
        for k in m {
            n.push(k);
        }
    }
}
pub use m_set::x_set;
pub mod m_mx {
    use super::*;
    pub fn x_mx(m: BTreeMap<U, W<9>>, n: &mut Vec<(U, W<9>)>) {
        for k in m {
            n.push(k);
        }
    }
}
pub use m_mx::x_mx;
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
include!("../../../fill/f12_20_30.rs");
