//! Compile only. The encoded gossip greeting write at #115 0x27013e0. No network operations.
use net_utils::{gossip::TcpGreeting, tcp::asynchronous::Stream};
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

/// The peer connection calls the wrapper at 0x2b6846e.
fn write(s: &mut Stream, message: &TcpGreeting, blocking: bool) -> Roots {
    roots(&s.write_bincode(message, blocking, "tcp greeting"))
}

fn main() {
    black_box(write as *const ());
}
