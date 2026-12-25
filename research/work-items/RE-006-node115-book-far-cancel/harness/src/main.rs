//! Driver: links the functions of the crate `book`. Compiled for comparison with node #115, never run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    book::users::keep();
}
