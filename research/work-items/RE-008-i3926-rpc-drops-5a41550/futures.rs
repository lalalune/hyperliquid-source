//! MIT. Layout probes for two RPC destructors. Poll behavior is outside scope.
// The three opaque waits have distinct, possibly unwinding destructors.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
macro_rules! waiting {
    ($name:ident,$n:expr) => {
        pub struct $name([u8; $n], bool);
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                black_box(&self.0[..]);
                assert!(black_box(self.1));
            }
        }
        impl Future for $name {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
    };
}
waiting!(First, 991);
waiting!(Inner, 2711);
waiting!(Last, 1999);
async fn deep(x: [u64; 3]) {
    let saved = [0u8; 9];
    let owned = Vec::<u8>::new();
    Inner([x[0] as u8; 2711], true).await;
    black_box((&owned, saved));
}
async fn mid(x: [u64; 3]) {
    deep([x[0]; 3]).await;
}
// The two words after mid represent storage of unknown type.
#[repr(C)]
struct Wrap<F>(F, [u64; 2]);
impl<F: Future<Output = ()>> Future for Wrap<F> {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
async fn stage(x: u64) {
    let owned = Vec::<u8>::new();
    let record = [x; 2];
    Wrap(mid([x; 3]), [x; 2]).await;
    black_box(&record);
    black_box(&owned);
}
async fn tail(x: [u64; 3]) {
    Last([x[0] as u8; 1999], true).await;
}
pub fn outer(x: &'static u64, n: u64) -> impl Future<Output = ()> {
    async move {
        First([n as u8; 991], true).await;
        stage(*x).await;
        tail([*x; 3]).await;
    }
}
fn keep<T>(f: T) {
    black_box(std::ptr::drop_in_place::<T> as unsafe fn(_));
    std::mem::forget(f)
}
fn main() {
    keep(outer(&1, 2));
    keep(stage(3));
    keep((stage(4), Vec::<u8>::new()));
}
