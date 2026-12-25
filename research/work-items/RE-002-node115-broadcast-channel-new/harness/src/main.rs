//! Driver of the library crate `chan`: it keeps the functions reachable. Nothing is run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    chan::users();
}
