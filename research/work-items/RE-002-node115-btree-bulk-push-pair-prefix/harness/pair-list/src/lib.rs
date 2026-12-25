// SPDX-License-Identifier: MIT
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
pub struct V0 { a: std::sync::Arc<String>, s: List, x: u64 }
/// The value of 0x1cfdaf0: two plain words before the 72-byte record of 0x1d25060.
pub type V = S2<[u64; 2], V0>;
pub fn x_big(b: &mut Vec<Big>) { b.pop(); }
pub fn collect(v: Vec<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn ring(v: VecDeque<(K, V)>) -> BTreeMap<K, V> { v.into_iter().collect() }
pub fn remove(m: &mut BTreeMap<K, V>, k: &K) -> Option<V> { m.remove(k) }
/// The map of 0x1d25060 itself (32-byte key to the 72-byte record), which the node builds in the same crate.
pub fn collect0(v: Vec<(K, V0)>) -> BTreeMap<K, V0> { v.into_iter().collect() }
pub fn remove0(m: &mut BTreeMap<K, V0>, k: &K) -> Option<V0> { m.remove(k) }
