//! Clean-room source for node 115 0x518d140: derived Clone of an EVM database and an L1Map.
#![forbid(unsafe_code)]
use db::EvmDb;
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box as keep;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

/// Small maps are a ring of rows, large maps a B-tree. Layout: the ring capacity is the niche.
#[derive(Clone)]
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Clone)]
pub struct DbAndMap {
    pub db: EvmDb,
    pub map: L1Map<u64, [u64; 3]>,
}

fn main() {
    keep(<DbAndMap as Clone>::clone as fn(&DbAndMap) -> DbAndMap);
}
