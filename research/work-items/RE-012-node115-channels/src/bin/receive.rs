//! Retain the one-word payload receiver without its caller.
use net_utils::channel::Receiver;
use std::{future::Future, hint::black_box, sync::Arc};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn poll<F: Future>(_: &F) -> *const () {
    F::poll as *const ()
}

fn receive(rx: &mut Receiver<Arc<Vec<u8>>>) -> *const () {
    poll(&rx.recv())
}

fn main() {
    black_box(receive as *const ());
}
