//! Keeps the probe functions. It is compiled, never run.
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[no_mangle]
#[inline(never)]
pub fn release(p: *mut u8, kind: u32) {
    if black_box((p as usize, kind)).0 == 1 {
        panic!()
    }
}

fn main() {
    black_box(node::gossip_rpc::GossipRpc::retain_client as *const ());
    black_box(node::maps::other as *const ());
    black_box(node::maps::first as *const ());
    black_box(n32::first32 as *const ());
    black_box(n32::other32 as *const ());
}
