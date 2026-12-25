//! Filler code that steers how rustc splits this crate into codegen units. It models nothing of the node.
#![allow(dead_code)]
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Mark;
trait Weight {
    fn weigh();
}
/// Inlined into two units, so that rustc merges them.
#[inline]
fn shared() {
    types::filler!(@body);
}
#[cfg(feature = "v1")]
impl Weight for Vec<Option<Mark>> {
    #[inline(never)]
    fn weigh() {
        shared()
    }
}
struct Glued;
impl Future for Glued {
    type Output = Result<u8, u8>;
    #[inline]
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        shared();
        Poll::Pending
    }
}
/// Many element types: their `RawVec` destructors give weight to the unit of `alloc::raw_vec`.
macro_rules! rows {
    ($($a:literal)*) => { $(
        black_box(core::ptr::drop_in_place::<Vec<[u8; $a]>> as unsafe fn(_));
        black_box(core::ptr::drop_in_place::<Vec<[u16; $a]>> as unsafe fn(_));
        black_box(core::ptr::drop_in_place::<Vec<[u32; $a]>> as unsafe fn(_));
        black_box(core::ptr::drop_in_place::<Vec<[u64; $a]>> as unsafe fn(_));
    )* };
}
#[cfg(feature = "r0")]
#[inline(never)]
fn rows() {
    rows!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24);
}

#[inline(never)]
pub fn users() {
    #[cfg(feature = "r0")]
    rows();
    #[cfg(feature = "g0")]
    black_box(<futures_util::future::SelectOk<Glued> as Future>::poll as fn(_, &mut Context<'_>) -> _);
    #[cfg(feature = "v1")]
    black_box(<Vec<Option<Mark>> as Weight>::weigh as fn());
}
