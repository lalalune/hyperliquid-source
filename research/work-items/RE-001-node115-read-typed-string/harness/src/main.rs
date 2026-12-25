//! `base::fu::read_typed` for a plain string: a file with the extension `.rmp` is MessagePack, any other file is JSON.
#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let path = std::env::args().next().unwrap_or_default();
    let _ = black_box(base::fu::read_typed::<String>(&path));
    let _ = black_box(base::fu::read_typed::<String>(black_box(&path)));
}
