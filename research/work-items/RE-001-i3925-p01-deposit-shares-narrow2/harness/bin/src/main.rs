#![forbid(unsafe_code)]
mod vault;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    vault::anchor();
}
