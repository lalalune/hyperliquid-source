#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod pairstore;
mod bulk;
mod combos;

fn main() {
    pairstore::run_all();
    bulk::run_all();
    combos::run_all();
}
