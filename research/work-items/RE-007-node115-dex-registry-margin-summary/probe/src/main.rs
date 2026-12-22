#![allow(dead_code)]
//! Clean-room probe for node 115 0x4201850 (issue 3920, MIT).
mod amounts;
mod summary;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    std::hint::black_box(summary::summary as fn(&summary::Source, &amounts::AmountMeta) -> summary::Resp);
}
