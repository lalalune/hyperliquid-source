use rayon::prelude::*;
use std::hint::black_box;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(black_box(4)).build().unwrap();
    black_box(pool.install(|| (0..black_box(50)).into_par_iter().sum::<usize>()));
    black_box(rayon::current_num_threads());
    black_box(rayon::current_thread_index());
    black_box(rayon::join(|| black_box(1), || black_box(2)));
}
