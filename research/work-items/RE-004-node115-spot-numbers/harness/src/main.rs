//! Driver: keeps every compared function reachable without letting LLVM see its arguments.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    spot_numbers::users::keep();
}
