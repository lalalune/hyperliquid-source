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
    black_box([node::channel::f0, node::channel::f1, node::channel::f2, node::channel::f3, node::channel::f4, node::channel::f5, node::channel::f6, node::channel::f7, node::channel::f8, node::channel::f9]);

    black_box(node::senders::more as *const ());
    black_box(node::users::a as *const ());
    black_box(node::users::b as *const ());
    black_box(node::users::a2 as *const ());
    black_box(node::users::b2 as *const ());
    black_box(base::other_spawn as *const ());
    black_box(node::node::node_disabler as *const ());
    black_box(node::node::other_drops as *const ());
    black_box(node::node::other_locks as *const ());
    black_box(node::node::other_delays as *const ());
}
