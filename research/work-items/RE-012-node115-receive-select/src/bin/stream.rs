//! Keep both #115 send-loop specializations available for static comparison.
//! The callbacks are type witnesses. The driver never polls either future.
use net_utils::{
    channel::Receiver,
    tcp::{asynchronous::Stream, peer::run},
};
use std::{future::Future, hint::black_box, sync::Arc};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn retain<F: Future>(_: F) -> *const () {
    F::poll as *const ()
}

fn start(socket: Stream, rx: Receiver<Arc<Vec<u8>>>, kind: u8, explicit: bool) -> *const () {
    let verify = async || Ok(());
    if explicit {
        retain(run::<true>(socket, rx, kind, verify, || {}))
    } else {
        retain(run::<false>(socket, rx, kind, verify, || {}))
    }
}

fn main() {
    black_box(start as *const ());
}
