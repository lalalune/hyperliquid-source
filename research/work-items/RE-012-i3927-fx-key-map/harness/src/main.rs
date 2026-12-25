//! Keeps the rebuilt functions. It is compiled, never run.
mod jem_shim;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    std::hint::black_box(map::keep());
}
