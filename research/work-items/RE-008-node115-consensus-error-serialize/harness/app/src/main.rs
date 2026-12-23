use cons::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(e(unsafe { &*(black_box(&[0u8; 0]).as_ptr() as *const Error) }));
}
