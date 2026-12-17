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

fn main() {
    black_box(node::startup::replica_cmds_end_height as *const ());
    black_box(node::startup::other_errors as *const ());
    black_box([node::startup::f0, node::startup::f1, node::startup::f2, node::startup::f3, node::startup::f4,
               node::startup::f5, node::startup::f6, node::startup::f7, node::startup::f8, node::startup::f9]);
}
