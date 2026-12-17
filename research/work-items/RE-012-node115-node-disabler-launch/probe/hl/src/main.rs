//! Keeps the probe functions. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn opaque(p: *const u8) {
    if black_box(p as usize) == 1 {
        panic!()
    }
}

#[no_mangle]
#[inline(never)]
pub fn release(p: *mut u8, kind: u32) {
    if black_box((p as usize, kind)).0 == 1 {
        panic!()
    }
}

fn main() {
    black_box(base::other_spawn as *const ());
    black_box(node::node_rs::node_disabler as *const ());
    black_box(node::node_rs::other_drops as *const ());
    black_box(node::node_rs::other_locks as *const ());
    black_box(node::node_rs::other_delays as *const ());
}
