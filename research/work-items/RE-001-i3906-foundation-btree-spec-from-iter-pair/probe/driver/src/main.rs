#![forbid(unsafe_code)]
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    black_box(iter_probe::a::collect_btree_entries as *const ());
    black_box(iter_probe::b::collect_btree_entries as *const ());
}
