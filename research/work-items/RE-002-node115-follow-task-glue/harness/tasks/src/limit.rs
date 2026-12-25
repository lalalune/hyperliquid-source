//! Awaited work that this packet does not show, as opaque futures.
use crate::parts::make;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// Awaited work without a destructor.
pub struct Plain<const N: usize>(pub [u64; N]);
impl<const N: usize> Future for Plain<N> {
    type Output = u64;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        make((self, cx))
    }
}
/// Work with N plain words after it.
#[repr(C)]
pub struct Before<const N: usize, F>(pub F, pub [u64; N]);
impl<const N: usize, F: Future> Future for Before<N, F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: the field is pinned with its owner.
        unsafe { self.map_unchecked_mut(|s| &mut s.0) }.poll(cx)
    }
}
