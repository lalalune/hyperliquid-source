//! Compile only. The encoded EVM snapshot page write at #115 0x2701050. No network operations.
use net_utils::{stream_protocols::EvmKvsMsg, tcp::asynchronous::Stream};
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

/// The snapshot writer calls the wrapper at 0x2ae3da0.
fn write(s: &mut Stream, message: &EvmKvsMsg, blocking: bool) -> Roots {
    roots(&s.write_bincode(message, blocking, "evm kvs"))
}

fn main() {
    black_box(write as *const ());
}
