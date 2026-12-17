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
    black_box(node::gossip_rpc::spawn_status_log as *const ());
    black_box(node::gossip_rpc::spawn_naps as *const ());
    black_box(node::maps::other as *const ());
    black_box(node::maps::walk as *const ());
    black_box(node::maps::walk_back as *const ());
    black_box(node::maps::same as *const ());
}
