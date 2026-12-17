//! Compile only. The encoded gossip request write at #115 0x2701770. No network operations.
use net_utils::{gossip::GossipRpcRequest, tcp::asynchronous::Stream};
use std::{future::Future, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

/// The request round calls the wrapper at 0x2b6a65f.
fn write(s: &mut Stream, message: &GossipRpcRequest, blocking: bool) -> Roots {
    roots(&s.write_bincode(message, blocking, "gossip rpc request"))
}

fn main() {
    black_box(write as *const ());
}
