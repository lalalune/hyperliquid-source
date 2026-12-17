#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(nv_reject::closed as *const ());
    black_box(nv_reject::pin());
    black_box(nv_reject::release as *const ());
}
