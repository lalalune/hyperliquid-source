// SPDX-License-Identifier: MIT
// Compiled with the P04 State and View layouts. No poll implementation is claimed.
use std::future::Future;
use up::{D, E};

// The inner future has a separate destructor. Only its storage and ability
// to unwind are needed in this caller.
struct Connect([u64; 93]);
impl Drop for Connect {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!()
        }
        black_box(self);
    }
}
impl Future for Connect {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
struct Both(Arc<D>, Arc<E>);

// Conditional moves can retain a flag even for a type whose drop optimizes away.
struct Pad<const N: usize>([u64; N]);
impl<const N: usize> Drop for Pad<N> {
    fn drop(&mut self) {}
}
type Saved = (
    Pad<24>,
    Big<1, 16>,
    Out<2, 7>,
    [u64; 3],
    Out<3, 1>,
    Out<4, 1>,
    Out<5, 1>,
    Arc<B>,
    Pad<3>,
    View,
    [u64; 9],
    Arc<C>,
    Pad<1>,
    Out<6, 1>,
    Out<7, 2>,
    Out<8, 2>,
    Both,
    Out<9, 2>,
    Out<10, 4>,
    Out<11, 44>,
);
extern "Rust" {
    fn prepare(s: State) -> Saved;
    fn connect() -> Connect;
}
async fn suspended(state: State) {
    let (
        prefix,
        large,
        links,
        words,
        c1,
        c2,
        c3,
        remote,
        space,
        view,
        values,
        shared,
        extra,
        queue,
        names,
        sender,
        both,
        channel,
        group,
        outbound,
    ) = unsafe { prepare(state) };
    #[cfg(normal)]
    let saved = black_box(0u32);
    #[cfg(shift)]
    let saved = black_box(0u64);
    unsafe { connect() }.await;
    black_box(saved);
    black_box((&names, &group, &words, &values));
    if black_box(false) {
        black_box((
            prefix, large, links, c1, c2, c3, remote, space, view, shared, extra, queue, sender,
            both, channel, outbound,
        ));
    }
}
fn glue<X>(_: fn(State) -> X) -> usize {
    #[cfg(normal)]
    const {
        assert!(std::mem::size_of::<X>() == 0xac8)
    };
    pin::<X>()
}
fn main() {
    black_box(
        glue(suspended)
            ^ pin::<State>()
            ^ pin::<Both>()
            ^ pin::<Connect>()
            ^ pin::<Out<11, 44>>()
            ^ pin::<View>()
            ^ first_b as fn(_) -> _ as usize
            ^ last_b as fn(_) -> _ as usize,
    );
}
