//! RE-009 #3923. History collection with an out-of-line, potentially unwinding value drop.
// Adapted from RE-002-node115-alloc-ring-row-units/probe.rs (MIT).
include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
#[allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map};
use std::collections::{BTreeMap, VecDeque};

#[repr(C)]
pub struct History(Option<u64>, [u64; 7]);
impl Drop for History {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self) }
    }
}
unsafe extern "Rust" {
    fn release(value: *mut History);
}
type K = u64;
type V = History;

#[inline(never)]
pub fn record(m: &mut L1Map<K, V>, k: K, v: V) {
    if let Entry::Vacant(e) = m.entry(k) {
        e.insert(v);
    }
}
#[inline(never)]
pub fn promote(d: VecDeque<(K, V)>) -> BTreeMap<K, V> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn demote(d: BTreeMap<K, V>) -> VecDeque<(K, V)> {
    d.into_iter().collect()
}

// Other vector users, so the shared reserve helper keeps its size and alignment arguments.
#[inline(never)]
pub fn other_tree(d: BTreeMap<u32, [u32; 5]>) -> Vec<(u32, [u32; 5])> {
    d.into_iter().collect()
}
#[inline(never)]
pub fn other_words(d: &[u32]) -> Vec<u32> {
    d.iter().map(|x| x ^ 5).filter(|x| *x != 9).collect()
}

fn main() {
    use std::hint::black_box as b;
    b(record as fn(_, _, _));
    b(promote as fn(_) -> _);
    b(demote as fn(_) -> _);
    b(other_tree as fn(_) -> _);
    b(other_words as fn(_) -> _);
}
