//! Retain the listener accept future and its cleanup. No sockets are opened.
use net_utils::tcp::incoming::Listener;
use std::{future::Future, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn roots<F: Future>(_: &F) -> (*const (), *const ()) {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

fn accept(listener: &Listener) -> (*const (), *const ()) {
    roots(&listener.accept())
}

fn main() {
    black_box(accept as *const ());
}
