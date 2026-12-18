//! MIT. Compile-only task layout models for node 115. Helpers are stand-ins.
#![allow(dead_code)]
use shared::Shared;
use std::{cell::UnsafeCell, hint::black_box, sync::Arc};
pub struct Value<const N: usize>(UnsafeCell<Box<dyn Send>>, [u64; N]);
impl<const N: usize> Drop for Value<N> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != 9);
    }
}
#[cfg(not(wider))]
type Work = Value<153>;
#[cfg(wider)]
type Work = Value<154>;
pub struct Pair(pub Box<dyn Send>, pub Box<dyn Send>);
struct Report<T> {
    work: T,
    context: (Arc<Shared>, Value<11>),
}
async fn report<T>(work: T, meta: [u64; 5], flag: bool) {
    let pending = Report {
        work,
        context: (
            Arc::new(Shared(Box::new(flag))),
            Value((Box::new(flag) as Box<dyn Send>).into(), [0; 11]),
        ),
    };
    let local = black_box(meta);
    std::future::ready(()).await;
    black_box((pending, local));
}
type Peer = (&'static u64, [u64; 3]);
async fn limit<T>(work: T, peer: &Peer, state: &Arc<Shared>) {
    report(work, [1; 5], false).await;
    black_box((peer, state));
}
fn retain<T: Future>(t: T, cx: &mut std::task::Context) {
    let mut t = std::pin::pin!(t);
    let _ = t.as_mut().poll(cx);
    black_box(std::ptr::drop_in_place::<T>);
    black_box(t);
}
pub fn connect(
    peer: Peer,
    tag: u64,
    state: Arc<Shared>,
    permits: Pair,
    work: Work,
    cx: &mut std::task::Context,
) {
    retain(
        async move {
            limit(work, &peer, &state).await;
            black_box((&permits, tag));
        },
        cx,
    );
}
pub struct Stream(Box<dyn Send>, [u64; 17]);
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != 42);
    }
}
pub struct Client(UnsafeCell<Box<dyn Send>>, [u64; 2]);
impl Drop for Client {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != 42);
    }
}
#[cfg(not(wider))]
type Rpc = Value<171>;
#[cfg(wider)]
type Rpc = Value<172>;
async fn record(meta: [u64; 6], work: Rpc, lo: u64, hi: u64, flag: bool) {
    let pending = Report {
        work,
        context: (
            Arc::new(Shared(Box::new(flag))),
            Value((Box::new(flag) as Box<dyn Send>).into(), [0; 11]),
        ),
    };
    black_box((meta, lo, hi));
    std::future::ready(()).await;
    black_box(pending);
}
async fn dispatch(permits: &UnsafeCell<Pair>, port: u64, work: Rpc) {
    record([port; 6], work, 0, 0, port == 0).await;
    black_box(permits);
}
#[inline(never)]
fn rpc(client: Client, stream: Stream) -> Rpc {
    #[cfg(wider)]
    let data = [black_box(client.1[0]); 172];
    #[cfg(not(wider))]
    let data = [black_box(client.1[0]); 171];
    Value((Box::new(stream) as Box<dyn Send>).into(), data)
}
pub fn incoming(
    client: Client,
    stream: Stream,
    permits: UnsafeCell<Pair>,
    port: u32,
    cx: &mut std::task::Context,
) {
    retain(
        async move {
            let work = rpc(client, stream);
            dispatch(&permits, port as u64, work).await;
        },
        cx,
    )
}

// Separate work types for the common and specialized branches of connections.rs.
#[cfg(not(wider))]
const FIRST: usize = 477;
#[cfg(wider)]
const FIRST: usize = 478;
#[cfg(not(wider))]
const SECOND: usize = 480;
#[cfg(wider)]
const SECOND: usize = 481;
type Handshake = Value<FIRST>;
async fn trace(work: Handshake, meta: [u64; 5], flag: bool) {
    let pending = Report {
        work,
        context: (
            Arc::new(Shared(Box::new(flag))),
            Value((Box::new(flag) as Box<dyn Send>).into(), [0; 11]),
        ),
    };
    let local = black_box(meta);
    std::future::ready(()).await;
    black_box((pending, local));
}
async fn gate(work: Handshake, peer: &Peer, state: &Arc<Shared>) {
    trace(work, [1; 5], false).await;
    black_box((state, peer));
}
async fn accept(stream: Stream, peer: &Peer, state: &Arc<Shared>, tag: u32) {
    let task = Value((Box::new(stream) as Box<dyn Send>).into(), [0; FIRST]);
    gate(task, peer, state).await;
    black_box(tag);
}
pub fn receive(stream: Stream, peer: &Peer, state: &Arc<Shared>, cx: &mut std::task::Context) {
    retain(accept(stream, peer, state, 0), cx)
}
type Exchange = Value<SECOND>;
async fn finish(work: Exchange, a: u64, b: u64, c: u64, d: u64, flag: bool) {
    let pending = Report {
        work,
        context: (
            Arc::new(Shared(Box::new(flag))),
            Value((Box::new(flag) as Box<dyn Send>).into(), [0; 11]),
        ),
    };
    let (i, j, k, l) = black_box((a, b, c, d));
    std::future::ready(()).await;
    black_box((pending, i, j, k, l));
}
async fn handle(work: Exchange, peer: &Peer, state: &Arc<Shared>) {
    finish(work, 0, 0, 0, 0, *peer.0 == 0).await;
    black_box(state);
}
pub fn second(work: Exchange, peer: &Peer, state: &Arc<Shared>, cx: &mut std::task::Context) {
    retain(handle(work, peer, state), cx)
}
