//! Compile the two concrete polls and their cancellation paths. The probe
//! never polls a future, binds a port or creates a Tokio runtime.
#[path = "../../RE-012-node115-listen-bind/listener-before.txt"]
mod listener;

use std::{future::Future, hint::black_box, net::SocketAddr};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn roots<F: Future>(_: &F) -> (*const (), *const ()) {
    (
        F::poll as *const (),
        std::ptr::drop_in_place::<F> as *const (),
    )
}

fn bind(address: SocketAddr) -> (*const (), *const ()) {
    roots(&listener::listen(address))
}

fn timer(seconds: f64) -> (*const (), *const ()) {
    roots(&listener::sleep_seconds(seconds))
}

fn main() {
    black_box(bind as *const ());
    black_box(timer as *const ());
}
