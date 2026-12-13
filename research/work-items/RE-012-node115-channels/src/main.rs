//! Static comparison roots for node #115. No queued item or socket is created.
use net_utils::{
    channel::{Receiver, Sender},
    tcp::outbound::{QueuedFrame, run},
};
use std::{future::Future, hint::black_box, net::SocketAddr, sync::Arc};
use tokio::sync::mpsc;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn poll<F: Future>(_: &F) -> *const () {
    F::poll as *const ()
}

fn recv(rx: &mut Receiver<Arc<Vec<u8>>>) -> *const () {
    poll(&rx.recv())
}

fn drain(address: SocketAddr, desc: String, rx: mpsc::Receiver<QueuedFrame>) -> *const () {
    poll(&run(address, desc, rx))
}

fn main() {
    black_box([
        recv as *const (),
        drain as *const (),
        Receiver::<Vec<u8>>::blocking_recv as *const (),
        Sender::<Box<[u8]>>::send as *const (),
    ]);
}
