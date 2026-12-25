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
    black_box(node::gossip_config::finish as *const ());
    black_box(node::gossip_config::replace as *const ());
    black_box(node::gossip_config::here as *const ());
    black_box(node::gossip_config::replace_pair as *const ());
    use node::users as u;
    black_box([u::stored as *const (), u::state as *const (), u::tree as *const (), u::home as *const (), u::message as *const (), u::shared as *const (), u::plain as *const (), u::pair as *const (), u::others as *const (), u::shares as *const (), u::all_lists as *const ()]);
}
