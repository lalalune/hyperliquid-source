//! Reading a frame and running work under a time limit, as nested futures shared by the tasks.
use crate::parts::{Bulk, Lead, make};
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

pub type Stream = Bulk<10, 0, Lead>;
/// Awaited work without a destructor.
pub struct Plain<const N: usize>(pub [u64; N]);
impl<const N: usize> Future for Plain<N> {
    type Output = u64;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<u64> {
        make((self, cx))
    }
}
#[derive(Clone, Copy)]
pub struct Limit(pub u64, pub u32, pub Action);
#[derive(Clone, Copy)]
pub enum Action {
    Close,
    Warn,
    Log,
    Retry,
    Ban,
    Slow,
    Skip,
    Count,
    Sample,
    Wait,
}
/// Work with N plain words in front of it.
#[repr(C)]
pub struct Behind<const N: usize, F>(pub [u64; N], pub F);
/// Work with N plain words after it.
#[repr(C)]
pub struct Before<const N: usize, F>(pub F, pub [u64; N]);
impl<const N: usize, F: Future> Future for Behind<N, F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: the field is pinned with its owner.
        unsafe { self.map_unchecked_mut(|s| &mut s.1) }.poll(cx)
    }
}
impl<const N: usize, F: Future> Future for Before<N, F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: the field is pinned with its owner.
        unsafe { self.map_unchecked_mut(|s| &mut s.0) }.poll(cx)
    }
}
/// Every task module has its own copy of these futures, so that their destructors are compiled beside its own.
macro_rules! limits {
    () => {
        async fn frame<H>(stream: &mut Stream, limit: [u64; 7], size: u64, _kind: u8) -> Option<H> {
            make(read(stream, make(limit), [1; 6], size).await)
        }
        async fn timed<F, T: Future<Output = Option<O>>, O, X: Copy>(
            work: F,
            more: X,
            size: u32,
            version: u32,
            retries: u8,
        ) -> Option<O> {
            black_box(());
            make::<_, T>((work, more, size, version, retries)).await
        }
        async fn limited<F, T: Future<Output = Option<O>>, O, X: Copy, Y: Copy>(
            limit: Limit,
            work: F,
            _more: Y,
            _id: u64,
        ) -> Option<O> {
            timed::<F, T, O, X>(work, make(limit.0), limit.1, 3, 4).await
        }
    };
}
pub(crate) use limits;
