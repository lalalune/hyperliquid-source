//! Keeps the functions of `dirs`. Compiled only, never run.
use std::hint::black_box as b;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    b(dirs::once as *const ());
    b(dirs::option as *const ());
}
