//! The final program: it carries the global allocator, as the node does; MIT.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    rows::run();
}
