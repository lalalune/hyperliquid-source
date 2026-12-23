use lru::LruCache;
use std::hint::black_box;
use std::num::NonZeroUsize;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let f = black_box(LruCache::<[u8; 20], [u64; 6]>::new as fn(NonZeroUsize) -> LruCache<[u8; 20], [u64; 6]>);
    let c = f(NonZeroUsize::new(black_box(5)).unwrap());
    black_box(&c);
}
