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
fn keep<T>(f: T) {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
    std::mem::forget(f)
}
// The eight words model unknown storage before wrap.
#[repr(C)]
struct Tracked<F>([u64; 8], F);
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
type Address = [u8; 20];
#[repr(C)]
struct Service([u64; 4], Address);
async fn rpc(s: &Service, addr: Address, x: [u64; 5]) {
    black_box(s);
    Tracked([0; 8], wrap(Call([x[0]; 433]), [x[1]; 7])).await;
    black_box(addr);
}
#[inline(never)]
fn produce<'a>(
    v: Vec<Address>,
    n: usize,
    s: &'a Service,
    x: &[u64; 5],
) -> Vec<Box<impl Future<Output = ()> + 'a>> {
    v.into_iter()
        .filter(|a| *a != s.1)
        .take(n)
        .map(|a| Box::new(rpc(s, a, *x)))
        .collect()
}
fn main() {
    let s = Service([0; 4], [0; 20]);
    keep(rpc(&s, [0; 20], [1; 5]));
    queues(rpc(&s, [0; 20], [1; 5]));
    black_box(produce as *const ());
}
