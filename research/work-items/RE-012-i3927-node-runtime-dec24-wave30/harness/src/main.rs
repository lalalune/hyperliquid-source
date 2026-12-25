#![allow(dead_code)]
mod jem_shim;
mod tracker;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    base::keep();
    black_box(tracker::Tracker::new as fn(_) -> _);
}
