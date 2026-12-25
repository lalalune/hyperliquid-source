//! Keeps the rebuilt function. It is compiled, never run.
mod jem_shim;
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;

/// Opaque work that may unwind, for the stand-ins in `base`.
#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

fn main() {
    black_box(node::node::engines as *const ());
    use node::users as u;
    black_box([u::d0 as *const (), u::d1 as *const (), u::d2 as *const (), u::d3 as *const (), u::d4 as *const (), u::d5 as *const (), u::d6 as *const (), u::d7 as *const (),
        u::d8 as *const (), u::d9 as *const (), u::e0 as *const (), u::e1 as *const (), u::e2 as *const (), u::e3 as *const (), u::e4 as *const (), u::e5 as *const ()]);
}
