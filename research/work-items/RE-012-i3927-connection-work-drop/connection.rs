// SPDX-License-Identifier: MIT
// Model only cancellation. The poll bodies and payloads are layout stand-ins.
mod stage;
use std::{future::Future, sync::Arc};
use up::{Permit, Ref, Shared};
#[repr(C)]
struct End(Ref<8>, Ref<9>, [u64; 2]);
extern "Rust" {
    fn finish(p: &mut End);
}
impl Drop for End {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self) }
    }
}
async fn write(x: [u64; 5]) {
    black_box(x);
    leaf::<20, 91>().await;
}
#[repr(C)]
struct Pending<F>(F, [u64; 2]);
impl<F: Future> Future for Pending<F> {
    type Output = F::Output;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::task::Poll::Pending
    }
}
async fn message(x: &str) {
    black_box(x);
    let v = black_box(Vec::<u8>::new());
    Pending(write([0; 5]), [0; 2]).await;
    black_box(&v);
}
extern "Rust" {
    fn create() -> (Arc<Shared>, Option<String>, [u64; 3]);
    fn acquire() -> Box<X>;
}
#[repr(u8)]
enum Answer {
    Data(Option<Ref<7>>),
    No,
    Other,
}
#[repr(C)]
struct Task([u64; 2], Leaf<21, 137>);
impl Future for Task {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
fn start(s: String) -> Task {
    black_box(s);
    Task([0; 2], leaf())
}
fn workload<const N: usize>(
    peer: Ref<N>,
    policy: Policy,
    stream: Stream,
    state: Ref<4>,
    permit: Option<Permit>,
    end: End,
    a: bool,
    b: bool,
) -> impl Future<Output = ()> {
    async move {
        black_box((&peer, &policy, &stream, &state, &permit, &end, a, b));
        let (owner, name, meta) = unsafe { create() };
        message("").await;
        if black_box(a) {
            if let Some(tmp) = name {
                // Keep the pending operation live across a possible unwind.
                let hold = start(tmp);
                drop(Z::<27, 0>(0));
                hold.await;
            }
        }
        let bx = unsafe { acquire() };
        let word = black_box(0u64);
        loop {
            let flag = black_box(false);
            match (std::future::pending::<Answer>().await, black_box([0u32; 4])) {
                (Answer::Data(Some(extra)), _) => {
                    write([0; 5]).await;
                    black_box(&extra);
                }
                (Answer::No, _) => {
                    let more = black_box(0u64);
                    let task = stage::operation();
                    task.await;
                    black_box(more);
                }
                _ => break,
            }
            black_box(flag);
        }
        #[cfg(not(shift))]
        if black_box(false) {
            drop(permit);
        }
        #[cfg(shift)]
        drop(permit);
        black_box((&bx, &owner, word, meta));
    }
}
fn glue<A, B, C, D, E, F, G, H, I>(_: fn(A, B, C, D, E, F, G, H) -> I) -> usize {
    const { assert!(std::mem::size_of::<I>() == 0xf10) };
    pin::<I>()
}
fn main() {
    black_box(
        pin::<Unw<330, 133>>()
            ^ pin::<Leaf<331, 145>>()
            ^ pin::<Leaf<333, 19>>()
            ^ pin::<Leaf<334, 50>>()
            ^ glue(workload::<5>)
            ^ glue(workload::<6>)
            ^ pin::<Stream>()
            ^ pin::<Policy>()
            ^ pin::<End>()
            ^ pin::<Unw<7887, 26>>()
            ^ pin::<Option<Permit>>()
            ^ pin::<Leaf<20, 91>>()
            ^ pin::<Leaf<21, 137>>(),
    );
}
