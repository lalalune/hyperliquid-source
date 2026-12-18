#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(cache_pair::pin_pair());
    black_box(cache_pair::payload::closed as *const ());
    black_box(cache_pair::payload::pin());
    black_box(cache_pair::payload::release as *const ());
}
