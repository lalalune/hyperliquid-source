//! Links the library crate with the allocator of the node. Compiled only, never run.
mod jem_shim;
#[global_allocator]
static A: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() { if std::env::args().count() == 99 { return; } home::run(); }
