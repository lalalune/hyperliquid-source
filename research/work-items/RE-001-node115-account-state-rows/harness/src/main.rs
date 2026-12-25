//! Driver: the account rows are compiled as a library.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    rows::run(&[[1; 20], [2; 20], [3; 20], [4; 20]]);
}
