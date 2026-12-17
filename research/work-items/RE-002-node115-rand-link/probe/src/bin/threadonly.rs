use rand::{Rng, RngCore};
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut rng = black_box(rand::thread_rng());
    black_box(rng.next_u64());
    black_box(rng.gen_range(0_u32..black_box(24)));
}
