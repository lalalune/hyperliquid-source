// MIT. Layout probes only. Call and Tracked expose opaque poll boundaries.
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
pub struct Call([u64; 433]);
impl Drop for Call {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(&self.0)[0] != 0);
    }
}
impl Future for Call {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
async fn wait(f: Call, x: u64, _y: u64, b: bool) {
    let _ = tokio::time::timeout(Duration::from_secs(x), f).await;
    black_box(b);
}
async fn wrap(f: Call, x: [u64; 7]) {
    wait(f, x[0], x[1], true).await;
}
async fn rpc(x: [u64; 14]) {
    Tracked(wrap(Call([x[0]; 433]), [x[1]; 7]), [0; 5]).await;
}
fn keep<T>(f: T) {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
    std::mem::forget(f)
}
fn main() {
    keep(rpc([1; 14]));
    queues(rpc([2; 14]));
}
// These five words model unknown trailing storage after wrap.
#[repr(C)]
struct Tracked<F>(F, [u64; 5]);
impl<F: Future<Output = ()>> Future for Tracked<F> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
fn queues<T>(x: T) {
    black_box(std::ptr::drop_in_place::<(String, Vec<Box<T>>, String)> as unsafe fn(_));
    std::mem::forget(x);
    black_box(std::ptr::drop_in_place::<(Vec<Box<T>>, String)> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Vec<Box<T>>> as unsafe fn(_));
}
