//! Stand-in types with the layout, comparison and drop code of one BTreeMap record of node #115.
use std::collections::{BTreeMap, VecDeque};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type H = [u8; 32];
#[repr(C)]
pub struct S2<A, B>(A, B);
/// Large item whose drop glue is a function of its own.
pub struct Big(String, String, String, String, String, String, String, String, String, String, String, String, String, String, u64);
pub struct List { v: Vec<S2<[u64; 2], Big>>, w: [u64; 4] }
pub type K = H;
pub struct V { a: std::sync::Arc<String>, s: List, x: u64 }
pub fn x_big(b: &mut Vec<Big>) { b.pop(); }
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
