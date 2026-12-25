//! Moves a whole map of precompile outcomes, keyed by input and gas limit, into another one. Names are descriptive.
#![forbid(unsafe_code)]
use base::l1_map::L1Map;
use bytes::Bytes;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Input {
    pub data: Bytes,
    pub gas: u64,
}

pub enum Outcome {
    Done { gas: u64, data: Bytes },
    Failed([u64; 5]),
    Refused([u64; 5]),
    Fatal([u64; 5]),
}

pub type Map = L1Map<Input, Outcome>;

#[inline(never)]
pub fn merge(all: &mut [Map], more: Map) {
    all[0].absorb(more);
}

fn main() {
    let mut all: Vec<Map> = black_box(Vec::new());
    merge(&mut all, black_box(L1Map::Small(Default::default())));
    black_box(&all);
    std::mem::forget(all);
}
