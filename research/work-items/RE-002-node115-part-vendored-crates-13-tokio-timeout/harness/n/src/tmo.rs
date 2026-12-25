//! Stand-ins for the node-runtime futures passed to tokio::time::timeout (sizes from the #115 copies).
use std::{future::Future, pin::Pin, task::{Context, Poll}, time::Duration};
pub struct Fut<const N: usize> { pub a: [u64; N], pub v: Vec<String> }
impl<const N: usize> Future for Fut<N> {
    type Output = u64;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u64> { Poll::Ready(self.a.iter().sum::<u64>() + self.v.len() as u64) }
}
/// Node futures may unwind in their drop (they are opaque first-party state machines), so drop_in_place::<F>
/// is invoked from the timeout cleanup. A drop through an opaque fn pointer gives the same.
impl<const N: usize> Drop for Fut<N> {
    fn drop(&mut self) { (std::hint::black_box(hook as fn(usize)))(self.v.len()) }
}
fn hook(_: usize) {}
fn timeout_fn<F: Future>(_: &F) -> fn(Duration, F) -> tokio::time::Timeout<F> { tokio::time::timeout::<F> }
#[inline(never)]
pub async fn run<const N: usize>(d: Duration, f: Fut<N>) -> Option<u64> {
    let t = std::hint::black_box(timeout_fn(&f))(d, f);
    t.await.ok()
}

/// A future without drop glue (the 0x48- and 0x58-byte node futures are never dropped in the timeout cleanup).
pub struct Plain<const N: usize> { pub a: [u64; N] }
impl<const N: usize> Future for Plain<N> {
    type Output = u64;
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u64> { Poll::Ready(self.a.iter().sum::<u64>()) }
}
#[inline(never)]
pub async fn run_plain<const N: usize>(d: Duration, f: Plain<N>) -> Option<u64> {
    let t = std::hint::black_box(timeout_fn(&f))(d, f);
    t.await.ok()
}

/// tokio::spawn::<F> for node-runtime futures of 0x3a8 and 0x398 bytes (0x2b13a30, 0x2b13c40).
#[inline(never)]
pub fn spawn_n<const N: usize>(f: Fut<N>) -> tokio::task::JoinHandle<u64> { std::hint::black_box(spawn_fn(&f))(f) }
fn spawn_fn<F: Future + Send + 'static>(_: &F) -> fn(F) -> tokio::task::JoinHandle<F::Output> where F::Output: Send + 'static { tokio::spawn::<F> }
