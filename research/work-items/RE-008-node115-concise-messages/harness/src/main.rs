//! Final crate: it holds the allocator and keeps the compared functions.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { types::keep(); server::keep(); }
