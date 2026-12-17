//! Preserve concrete futures for object inspection. No network operations.
use net_utils::{stream_protocols::AbciStreamGreeting, tcp::asynchronous::Stream};
use std::{future::Future, hint::black_box, sync::Arc};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Roots = (*const (), *const ());

fn roots<F: Future>(_: &F) -> Roots {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

fn shared(s: &mut Stream, msg: &Arc<AbciStreamGreeting>, mode: bool) -> Roots {
    roots(&s.write_abci_greeting(msg, mode))
}

fn inline(s: &mut Stream, msg: &AbciStreamGreeting) -> Roots {
    roots(&s.write_rejection_greeting(msg))
}

fn frame(s: &mut Stream, bytes: &[u8]) -> Roots {
    roots(&s.write_frame(bytes, None))
}

fn main() {
    black_box([shared as *const (), inline as *const (), frame as *const ()]);
}
