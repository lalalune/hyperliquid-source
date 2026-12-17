use rpc_reply::*;
use std::hint::black_box;
use std::ptr::drop_in_place;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    black_box(drop_pair as *const ());
    black_box(drop_in_place::<String> as *const ());
    black_box(drop_in_place::<error::ConsensusError> as *const ());
    black_box(drain as *const ());
    black_box(release as *const ());
    black_box(drop_in_place::<Reply> as *const ());
    black_box(drop_in_place::<Result<Reply, error::NodeError>> as *const ());
    black_box(drop_in_place::<error::NodeError> as *const ());
}
#[inline(never)]
pub fn drain(
    m: std::collections::BTreeMap<std::net::Ipv4Addr, (u64, bool)>,
    visit: fn((std::net::Ipv4Addr, (u64, bool))),
) {
    for pair in m {
        visit(pair)
    }
}
#[inline(never)]
pub fn release(a: Reply, b: error::NodeError) {
    drop(a);
    drop(b)
}
