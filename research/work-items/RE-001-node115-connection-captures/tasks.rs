//! MIT. Compile-only task layout models for node 115. Helpers are stand-ins.
#![allow(dead_code)]
use shared::Shared;
use std::{cell::UnsafeCell, hint::black_box, sync::Arc};
pub struct Value<const N: usize, const ID: usize = 0>(UnsafeCell<Box<dyn Send>>, [u64; N]);
impl<const N: usize, const ID: usize> Drop for Value<N, ID> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != ID as u64);
    }
}
struct Report<T> {
    work: T,
    context: (Arc<Shared>, Value<11>),
}
type Peer = (&'static u64, [u64; 3]);
fn retain<T: Future>(t: T, cx: &mut std::task::Context) {
    let mut t = std::pin::pin!(t);
    let _ = t.as_mut().poll(cx);
    black_box(std::ptr::drop_in_place::<T>);
    black_box(t);
}
#[repr(C)]
pub struct Stream(char, [u64; 16], Box<dyn Send>);
impl Drop for Stream {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != 42);
    }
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
type Exchange<const N: usize> = Value<SECOND, N>;
async fn finish<const N: usize>(work: Exchange<N>, a: u64, b: u64, c: u64, d: u64, flag: bool) {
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
async fn handle<const N: usize>(work: Exchange<N>, peer: &Peer, state: &Arc<Shared>) {
    finish(work, 0, 0, 0, 0, *peer.0 == 0).await;
    black_box(state);
}
use shared::Ref;
enum Mode {
    A,
    B,
    C,
    D,
    #[cfg(wrong)]
    E,
}
struct Full(Ref<1>, Ref<2>, Ref<3>, Mode);
type Policy = Option<Full>;
#[cfg(wrong)]
const PREFIX: usize = 3;
#[cfg(not(wrong))]
const PREFIX: usize = 2;
#[repr(u8)]
enum Auth {
    Active([u64; PREFIX], Ref<8>, Ref<9>, Value<3, 10>, Value<3, 11>),
    Idle,
}
struct Config<const N: usize> {
    listener: Ref<4>,
    peer: Ref<N>,
    policy: Policy,
    state: Arc<Shared>,
    auth: Auth,
}
fn outer<const N: usize>(
    cfg: Config<N>,
    stream: Stream,
    state: Arc<Shared>,
    last: Ref<7>,
    port: u32,
    ok: bool,
    cx: &mut std::task::Context,
) {
    retain(
        async move {
            black_box(&cfg);

            accept(stream, &(&0, [0; 3]), &cfg.state, port).await;
            let a = black_box(port);
            let b = black_box(Box::new(1));
            let c = black_box(Box::new(2));
            let d = black_box(Box::new(3));
            #[cfg(not(short))]
            let e = black_box(Box::new(4));
            #[cfg(short)]
            let e = ();
            let addr = black_box(&0u64);
            let temp = state.clone();
            let w = Value::<SECOND, N>(
                (Box::new((cfg.peer, cfg.policy, state, b, c, d, e)) as Box<dyn Send>).into(),
                [0; SECOND],
            );
            handle(w, &(&0, [0; 3]), &temp).await;
            black_box((&a, &addr, &last, ok));
        },
        cx,
    );
}
#[inline(never)]
pub fn pin() {
    black_box(std::ptr::drop_in_place::<Config<5>> as *const ());
    black_box(std::ptr::drop_in_place::<Config<6>> as *const ());
    black_box(outer::<5> as *const ());
    black_box(outer::<6> as *const ());
    black_box(std::ptr::drop_in_place::<Policy> as *const ());
}
