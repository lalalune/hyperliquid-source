//! Stand-in types with the layout, comparison and drop code of one BTreeMap record of node #115.
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type H = [u8; 32];
pub type W<const N: usize> = [u64; N];
#[repr(C)]
pub struct S2<A, B>(A, B);
/// Tagged head (word 0 is 0 or 1), vector of words, optional vector of 32-byte rows.
#[repr(C)]
pub struct E1<const A: usize, const B: usize> { head: Option<u64>, p: [u64; A], v: Vec<u64>, q: [u64; B], o: Option<Vec<H>> }
pub type B = S2<E1<4, 2>, W<12>>;
pub type K = u64;
/// The tag of `C` is the third value of the head tag of `A`, eight bytes in front of its body.
pub enum V { A(B, u64), C(B) }
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
