//! RE-002 #11389: tokio 1.53.1 `broadcast::Receiver<Ev>::recv_ref` of node #115 (0x59640e0).
//! Ev is a layout stand-in for the node payload: an enum whose first variant holds two Arcs (the second optional)
//! and whose other variant holds one Arc of a third type; the Arc payload types live in the ty crate. The node
//! payload type itself is not identified.
//! The functions below are harness users of the channel (build device): they keep the sender, the receiver and
//! several Recv futures alive. This crate is an rlib built with one codegen unit, and a small driver binary links it.
//! All names are ours. MIT.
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
#[inline(never)]
pub fn drive(rx: &mut Receiver<Ev>, cx: &mut Context) -> Poll<Result<Ev, RecvError>> {
    let f = std::pin::pin!(rx.recv());
    f.poll(cx)
}
#[inline(never)]
pub fn drive2(rx: &mut Receiver<Ev>, cx: &mut Context) -> u64 {
    let f = std::pin::pin!(rx.recv());
    match f.poll(cx) { Poll::Ready(Ok(_)) => 1, Poll::Ready(Err(_)) => 2, Poll::Pending => 3 }
}
#[inline(never)]
pub fn drive3(rx: Receiver<Ev>) {
    drop(rx)
}
#[inline(never)]
pub fn drive4(rx: &mut Receiver<Ev>, cx: &mut Context) -> u64 {
    let f = std::pin::pin!(rx.recv());
    match f.poll(cx) { Poll::Ready(Ok(Ev::One(_))) => 1, Poll::Ready(Err(_)) => 2, _ => 3 }
}
#[inline(never)]
pub fn drive5(rx: &mut Receiver<Ev>, cx: &mut Context) -> u64 {
    let f = std::pin::pin!(rx.recv());
    match f.poll(cx) { Poll::Ready(Ok(Ev::Two(..))) => 1, Poll::Ready(Err(_)) => 7, _ => 3 }
}
#[inline(never)]
pub fn mk(n: usize) -> (tokio::sync::broadcast::Sender<Ev>, Receiver<Ev>) {
    tokio::sync::broadcast::channel(n)
}
#[inline(never)]
pub fn send(tx: &tokio::sync::broadcast::Sender<Ev>, e: Ev) -> usize {
    tx.send(e).unwrap_or(0)
}
#[inline(never)]
pub fn dtx(tx: tokio::sync::broadcast::Sender<Ev>) {
    drop(tx)
}
