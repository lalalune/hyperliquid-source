//! Independent model of node #115 code: only the machine code is compared, names are descriptive.
#![allow(dead_code)]
mod deploy;
mod err;
mod spot_meta;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(deploy::check as fn(_, _) -> _);
    std::hint::black_box(deploy::other_pairs as fn(_, _, _) -> _);
}
