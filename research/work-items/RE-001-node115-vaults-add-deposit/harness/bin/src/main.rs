#![forbid(unsafe_code)]
mod partition;
mod vault;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    vault::anchor();
    partition::keep();
}
