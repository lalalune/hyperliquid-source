use std::hint::black_box;
use textwrap::{HyphenSplitter, WordSplitter};
use threadpool::ThreadPool;

#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let mut pool = ThreadPool::new(black_box(2));
    let second = pool.clone();
    pool.execute(|| {
        black_box(HyphenSplitter.split(black_box("north-west")));
    });
    pool.set_num_threads(black_box(3));
    black_box((pool.queued_count(), pool.active_count(), pool.panic_count()));
    second.join();
}
