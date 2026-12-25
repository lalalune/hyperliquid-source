//! Parallel for_each passes over exchange-shaped rows: the rayon bridge helpers of node #115 0x29f89a0, 0x29f8f40, 0x29fb4b0, 0x29f9b70 and 0x29fa7c0.
//! Independently authored (MIT). Types are stand-ins with the sizes and offsets that the node code shows; names are descriptive.
use indexmap::IndexMap;
use rayon::prelude::*;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod passes;
#[cfg(any(w0, w1, w2, w3))]
mod weight;

fn main() {
    use passes::*;
    let ctx = black_box(Ctx { k: [1; 8] });
    black_box(perps as fn(&mut [Owner], &Ctx))(&mut black_box(Vec::new()), &ctx);
    black_box(spots as fn(&mut [Row], &Ctx))(&mut black_box(Vec::new()), &ctx);
    black_box(assets as fn(&IndexMap<u64, u64>, &Ctx))(&black_box(IndexMap::new()), &ctx);
    #[cfg(any(w0, w1, w2, w3))]
    weight::keep();
}
