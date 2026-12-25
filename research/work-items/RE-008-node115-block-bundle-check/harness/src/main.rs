//! Final crate: it holds the allocator and keeps the compared function.
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { server::bundle::keep(); }
