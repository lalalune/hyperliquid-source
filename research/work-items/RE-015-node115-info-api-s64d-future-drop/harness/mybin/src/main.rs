//! Driver that instantiates, polls and drops the modelled futures (MIT).
use mylib::*;
use tikv_jemallocator::Jemalloc;
use std::task::{Context, Poll, Waker};
#[global_allocator]
static GLOBAL_X: Jemalloc = Jemalloc;
static B: u8 = 1;
fn main() {
    let h = Handler { inner: Inner(std::hint::black_box(3)) };
    let arg = Arg(Tri::S(String::from("x")), String::from("y"), [1, 2]);
    let mut f = h.bp(arg, ReqCtxPP(&B, &B));
    let mut cx = Context::from_waker(Waker::noop());
    if let Poll::Ready(v) = f.as_mut().poll(&mut cx) { println!("{v}"); }
    drop(f);
    let mut g = Inner::q_str(String::from("a"), ReqCtxPP(&B, &B), &h.inner);
    let _ = g.as_mut().poll(&mut cx);
    drop(Inner::q_str_u64((String::from("b"), 2), ReqCtxPP(&B, &B), &h.inner));
    drop(Inner::q_str_a20((String::from("c"), [3; 20]), ReqCtxPP(&B, &B), &h.inner));
}
