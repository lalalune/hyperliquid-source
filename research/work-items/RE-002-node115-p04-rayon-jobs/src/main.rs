#![forbid(unsafe_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod jobs;
use std::hint::black_box as bb;
fn main() {
    let n = bb(std::env::args().count());
    jobs::run(n);
}
