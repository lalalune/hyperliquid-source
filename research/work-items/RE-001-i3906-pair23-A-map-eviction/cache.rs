#![allow(dead_code)]
mod l1_map;
use l1_map::L1Map;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;
type Pair = (Arc<[u8; 16]>, Arc<[u8; 32]>);

pub fn oldest(m: &mut L1Map<u64, BTreeSet<[u8; 20]>>) -> Option<(u64, BTreeSet<[u8; 20]>)> {
    m.pop_first()
}
pub fn numbered(m: &mut L1Map<NonZeroU32, u64>) -> Option<(NonZeroU32, u64)> {
    m.pop_first()
}
pub fn cache(m: &mut L1Map<u64, Pair>) -> Option<(u64, Pair)> {
    m.pop_first()
}
pub fn reset(m: &mut L1Map<u64, Pair>) {
    m.clear()
}
pub fn numbered_direct(m: &mut BTreeMap<NonZeroU32, u64>) -> Option<(NonZeroU32, u64)> {
    m.pop_first();
    m.pop_first()
}
pub fn cache_direct(m: &mut BTreeMap<u64, Pair>) -> Option<(u64, Pair)> {
    m.pop_first();
    m.pop_first()
}

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
