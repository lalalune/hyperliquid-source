mod jem_shim;
mod parts;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

fn main() {
    black_box(parts::boxed as fn(_) -> _);
    black_box(parts::give as fn(_));
    #[cfg(not(feature = "plain"))]
    black_box(parts::current as fn());
}
