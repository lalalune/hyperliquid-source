//! Retain the poll and cancellation code for #115 port selection. Never poll it.
#[allow(dead_code)]
#[path = "../../../../src/node-runtime/src/node_port.rs"]
mod node_port;

use net_utils::tcp::incoming::Listener;
use node_port::NodePort;
use std::{future::Future, hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn roots<F: Future>(_: &F) -> (*const (), *const ()) {
    (F::poll as *const (), drop_in_place::<F> as *const ())
}

fn bind(port: NodePort) -> (*const (), *const ()) {
    roots(&Listener::bind(port.listen_address()))
}

fn accept(listener: &Listener) -> (*const (), *const ()) {
    roots(&listener.accept())
}

fn main() {
    black_box(accept as *const ());
    black_box(bind as *const ());
    black_box(drop_in_place::<std::io::Error> as *const ());
}
