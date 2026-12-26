//! Program around the library, so that the library is linked with thin LTO.
mod jem;

#[global_allocator]
static ALLOCATOR: jem::Jemalloc = jem::Jemalloc;

fn main() {
    vote_maps::keep();
}
