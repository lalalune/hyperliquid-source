//! Compile-only models for three levels of nested future cleanup.
#![allow(dead_code)]
use std::{cell::UnsafeCell, hint::black_box};
// Opaque operation. Only its layout and an out-of-line fallible drop matter.
pub struct Work(UnsafeCell<Box<dyn Send>>, [u64; 131]);
impl Drop for Work {
    #[inline(never)]
    fn drop(&mut self) {
        assert_ne!(black_box(self.1[0]), 0);
    }
}
impl Future for Work {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
type Deadline = tokio::time::Timeout<Work>;
pub async fn inner(meta: [u64; 6], work: Work, lo: u64, hi: u64, flag: bool) {
    black_box((meta, hi));
    #[cfg(not(feature = "local"))]
    let _ = tokio::time::timeout(std::time::Duration::from_secs(lo), work).await;
    #[cfg(feature = "local")]
    {
        let pending = tokio::time::timeout(std::time::Duration::from_secs(lo), work);
        black_box(hi);
        let _ = pending.await;
    }
    black_box(flag);
}
pub async fn middle(meta: [u64; 2], work: Work, rest: [u64; 1]) {
    inner([0; 6], work, meta[0], rest[0], false).await;
}
pub async fn outer(prefix: [u64; 7]) {
    middle(
        [0; 2],
        Work(UnsafeCell::new(Box::new(())), [0; 131]),
        [prefix[0]],
    )
    .await;
}
fn pointer<F: Future>(_: F) {
    black_box(std::ptr::drop_in_place::<F> as unsafe fn(*mut F));
}
pub fn retain(x: Work, y: Work) {
    pointer(inner([0; 6], x, 0, 0, false));
    pointer(middle([0; 2], y, [0; 1]));
    pointer(outer([0; 7]));
    black_box(std::ptr::drop_in_place::<Deadline> as unsafe fn(*mut Deadline));
}
