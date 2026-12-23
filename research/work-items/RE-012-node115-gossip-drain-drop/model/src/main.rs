use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    cache_pair::pin_batch();
    cache_pair::pin_drain();
    black_box(cache_pair::pin_pair());
    black_box(cache_pair::payload::closed as *const ());
    black_box(cache_pair::payload::pin());
    black_box(cache_pair::payload::release as *const ());
}
