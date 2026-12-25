//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod filler;
mod opaque;
mod shared;
mod user;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    // Keep the drop glue reachable without letting LLVM see its arguments.
    shared::keep();
    lock::keep();
    std::hint::black_box(user::release as fn(_, _));
    std::hint::black_box(filler::run as fn(_));
}
