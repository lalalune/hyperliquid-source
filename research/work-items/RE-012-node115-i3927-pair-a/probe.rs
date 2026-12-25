// SPDX-License-Identifier: MIT
//! Compile only. The three resource destructors are opaque, potentially
//! unwinding boundaries. No polling or resource implementation is claimed.
#![forbid(unsafe_code)]
use std::{
    future::Future,
    hint::black_box,
    mem::ManuallyDrop,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, Instant},
};

struct Stream([u64; 19]);
#[repr(C)]
struct Job<const N: usize>(ManuallyDrop<Stream>, [u64; N]);
#[repr(C)]
struct Timed<const N: usize>([u64; 14], ManuallyDrop<Job<N>>);

// Each stand-in represents one whole out-of-line release, including its
// fields. ManuallyDrop prevents a second compiler-generated release.
#[inline(never)]
fn boundary<T>(value: &mut T) {
    assert!(!black_box(false));
    black_box(value);
}
impl Drop for Stream {
    fn drop(&mut self) {
        boundary(&mut self.0)
    }
}
impl<const N: usize> Drop for Job<N> {
    fn drop(&mut self) {
        boundary(self)
    }
}
impl<const N: usize> Drop for Timed<N> {
    fn drop(&mut self) {
        boundary(self)
    }
}
impl<const N: usize> Future for Timed<N> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

async fn timed<const N: usize>(job: Job<N>, name: &'static str, secs: f64, flag: bool) {
    let start = Instant::now();
    let duration = Duration::from_secs_f64(secs);
    black_box(duration);
    Timed([0; 14], ManuallyDrop::new(job)).await;
    black_box((flag, name, secs, start));
}
async fn outer<const N: usize>(name: &'static str, job: Job<N>, secs: f64) {
    timed(job, name, secs, false).await
}

async fn checks(stream: Stream, peer: usize, mode: u32) {
    outer(
        "connection_checks",
        Job(ManuallyDrop::new(stream), [0; 461]),
        5.,
    )
    .await;
    black_box((peer, mode));
}

// Take the addresses without constructing or running any future.
#[inline(never)]
pub fn keep() -> [usize; 3] {
    fn glue<A, B, C, F>(_: fn(A, B, C) -> F) -> usize {
        std::ptr::drop_in_place::<F> as *const () as usize
    }
    [glue(outer::<461>), glue(outer::<463>), glue(checks)]
}
