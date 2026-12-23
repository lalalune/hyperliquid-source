//! RE-010 #3924: tokio 1.53.1 broadcast channel instances of node #115 for one node-runtime payload type.
//! Recv::poll (0x59d6520), Receiver::drop (0x5969290), Sender::send (0x5963aa0), the slot buffer drop
//! (0x594de60) and the payload drop glue (0x5956b80). Ev is a layout stand-in for the node payload: an enum
//! whose first variant holds two Arcs (the second optional) and whose other variant holds one Arc of a third type;
//! the Arc payload types live in the ty crate. The node payload type itself is not identified.
//! The drive functions are harness users of the channel (build device): the channel needs its sender, receiver
//! and Recv users for rustc to keep the RecvGuard drop inlined and the payload drop out of line as in the node.
//! All names are ours. MIT.
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::future::Future;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast::Receiver;
#[derive(Clone)]
pub enum Ev {
    One(Arc<ty::C>),
    Two(Arc<ty::A>, Option<Arc<ty::B>>),
}
#[unsafe(no_mangle)]
pub fn drive(rx: &mut Receiver<Ev>, cx: &mut Context) -> Poll<Result<Ev, RecvError>> {
    let f = std::pin::pin!(rx.recv());
    f.poll(cx)
}
#[unsafe(no_mangle)]
pub fn drive2(rx: &mut Receiver<Ev>, cx: &mut Context) -> u64 {
    let f = std::pin::pin!(rx.recv());
    match f.poll(cx) { Poll::Ready(Ok(_)) => 1, Poll::Ready(Err(_)) => 2, Poll::Pending => 3 }
}
#[unsafe(no_mangle)]
pub fn drive3(rx: Receiver<Ev>) {
    drop(rx)
}
#[unsafe(no_mangle)]
pub fn drive4(rx: &mut Receiver<Ev>, cx: &mut Context) -> u64 {
    let f = std::pin::pin!(rx.recv());
    match f.poll(cx) { Poll::Ready(Ok(Ev::One(_))) => 1, Poll::Ready(Err(_)) => 2, _ => 3 }
}
#[unsafe(no_mangle)]
pub fn drive5(rx: &mut Receiver<Ev>, cx: &mut Context) -> u64 {
    let f = std::pin::pin!(rx.recv());
    match f.poll(cx) { Poll::Ready(Ok(Ev::Two(..))) => 1, Poll::Ready(Err(_)) => 7, _ => 3 }
}
#[unsafe(no_mangle)]
pub fn mk() -> (tokio::sync::broadcast::Sender<Ev>, Receiver<Ev>) {
    tokio::sync::broadcast::channel(64)
}
#[unsafe(no_mangle)]
pub fn send(tx: &tokio::sync::broadcast::Sender<Ev>, e: Ev) -> usize {
    tx.send(e).unwrap_or(0)
}
#[unsafe(no_mangle)]
pub fn dtx(tx: tokio::sync::broadcast::Sender<Ev>) {
    drop(tx)
}
fn main() {
    std::hint::black_box(drive as usize);
    std::hint::black_box(mk as usize);
    std::hint::black_box(send as usize);
    std::hint::black_box(dtx as usize);
    std::hint::black_box(drive2 as usize);
    std::hint::black_box(drive3 as usize);
    std::hint::black_box(drive4 as usize);
    std::hint::black_box(drive5 as usize);
}
