use std::collections::{BTreeMap, VecDeque};
pub enum MapOrDeque<K, V> { Deque(VecDeque<(K, V)>), Map(BTreeMap<K, V>) }
pub struct Payload(pub [u64; 9]);
pub struct C { pub cur: Payload, pub hist: MapOrDeque<u64, Payload>, pub rest: [u64; 8] }
#[inline(never)]
pub fn project(p: &Payload, flag: bool, c: &C) -> MapOrDeque<[u8; 20], u64> {
    let _ = (p, flag, c); MapOrDeque::Deque(VecDeque::new())
}
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
