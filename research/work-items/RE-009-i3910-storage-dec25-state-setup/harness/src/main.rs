mod jem_shim;
use std::hint::black_box;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
fn main() {
    black_box(base::State::<()>::with as *const ());
}
