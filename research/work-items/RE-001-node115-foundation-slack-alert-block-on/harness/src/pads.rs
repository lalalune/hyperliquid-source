//! Stand-ins for the node's other code in three modules of the standard library and tokio. rustc places an instance by the
//! module of its type and merges the smallest modules first. These make the modules `core::pin`, `core::future::poll_fn` and
//! `tokio::runtime::park` large, so that each gets its own unit, as in the node.
use std::future::{poll_fn, Future};
use std::pin::{pin, Pin};
use std::task::{Context, Poll};

macro_rules! x8 { ($($t:tt)*) => { $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* $($t)* } }
#[inline]
fn heavy<const N: usize>(a: &mut u64) {
    x8! { x8! { x8! { x8! { *a ^= N as u64; } } } }
}
fn future<const N: usize>(mut a: u64) -> impl Future<Output = u64> {
    async move { heavy::<N>(&mut a); heavy::<N>(&mut a); heavy::<N>(&mut a); heavy::<N>(&mut a); a }
}
#[inline(never)]
fn poll_dyn<F: Future>(f: Pin<&mut F>, cx: &mut Context<'_>) -> bool { f.poll(cx).is_ready() }
#[inline(never)]
fn behind_pin<const N: usize>(cx: &mut Context<'_>) -> bool {
    let mut f = pin!(future::<N>(N as u64));
    let mut g = f.as_mut();
    poll_dyn(Pin::new(&mut g), cx)
}
#[inline(never)]
fn behind_poll_fn<const N: usize>(cx: &mut Context<'_>) -> bool {
    let mut a = N as u64;
    let f = pin!(poll_fn(move |_| { heavy::<N>(&mut a); heavy::<N>(&mut a); heavy::<N>(&mut a); heavy::<N>(&mut a); Poll::Ready(a) }));
    poll_dyn(f, cx)
}
#[inline(never)]
fn parked<const N: usize>(h: &tokio::runtime::Handle) -> bool { h.block_on(future::<N>(N as u64)) == 1 }

#[inline(never)]
pub fn all(h: &tokio::runtime::Handle) {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let _ = (&mut cx, h);
    behind_pin::<0>(&mut cx);
    behind_poll_fn::<0>(&mut cx);
    parked::<0>(h);
    behind_pin::<1>(&mut cx);
    behind_poll_fn::<1>(&mut cx);
    parked::<1>(h);
    behind_pin::<2>(&mut cx);
    behind_poll_fn::<2>(&mut cx);
    parked::<2>(h);
    behind_pin::<3>(&mut cx);
    behind_poll_fn::<3>(&mut cx);
    parked::<3>(h);
    behind_pin::<4>(&mut cx);
    behind_poll_fn::<4>(&mut cx);
    parked::<4>(h);
    behind_pin::<5>(&mut cx);
    behind_poll_fn::<5>(&mut cx);
    parked::<5>(h);
    behind_pin::<6>(&mut cx);
    behind_poll_fn::<6>(&mut cx);
    parked::<6>(h);
    behind_pin::<7>(&mut cx);
    behind_poll_fn::<7>(&mut cx);
    parked::<7>(h);
    behind_pin::<8>(&mut cx);
    behind_poll_fn::<8>(&mut cx);
    parked::<8>(h);
    behind_pin::<9>(&mut cx);
    behind_poll_fn::<9>(&mut cx);
    parked::<9>(h);
    behind_pin::<10>(&mut cx);
    behind_poll_fn::<10>(&mut cx);
    parked::<10>(h);
    behind_pin::<11>(&mut cx);
    behind_poll_fn::<11>(&mut cx);
    parked::<11>(h);
    behind_pin::<12>(&mut cx);
    behind_poll_fn::<12>(&mut cx);
    parked::<12>(h);
    behind_pin::<13>(&mut cx);
    behind_poll_fn::<13>(&mut cx);
    parked::<13>(h);
    behind_pin::<14>(&mut cx);
    behind_poll_fn::<14>(&mut cx);
    parked::<14>(h);
    behind_pin::<15>(&mut cx);
    behind_poll_fn::<15>(&mut cx);
    parked::<15>(h);
    behind_pin::<16>(&mut cx);
    behind_poll_fn::<16>(&mut cx);
    parked::<16>(h);
    behind_pin::<17>(&mut cx);
    behind_poll_fn::<17>(&mut cx);
    parked::<17>(h);
    behind_pin::<18>(&mut cx);
    behind_poll_fn::<18>(&mut cx);
    parked::<18>(h);
    behind_pin::<19>(&mut cx);
    behind_poll_fn::<19>(&mut cx);
    parked::<19>(h);
}
