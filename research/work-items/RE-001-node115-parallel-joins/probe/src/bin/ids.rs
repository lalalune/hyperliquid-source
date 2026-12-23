//! A parallel scan that consumes a list of ids.
use rayon::prelude::*;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn marks(ids: Vec<u64>, table: &[u64]) -> Vec<(u64, u64)> {
    ids.into_par_iter().filter_map(|id| table.get(id as usize).map(|mark| (id, *mark))).collect()
}

fn main() {
    black_box(marks as fn(_, _) -> _);
}
