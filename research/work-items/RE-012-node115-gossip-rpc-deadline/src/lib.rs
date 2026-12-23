//! RPC cancellation model adapted from RE-012-node115-nested-timeout-drops.
use std::{cell::UnsafeCell, hint::black_box};
// Opaque operation. Only its layout and an out-of-line fallible drop matter.
#[cfg(not(feature = "short"))]
const WORDS: usize = 171;
#[cfg(feature = "short")]
const WORDS: usize = 170;
#[allow(dead_code)]
pub struct Work(UnsafeCell<Box<dyn Send>>, [u64; WORDS]);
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
pub async fn inner(work: Work, desc: &str, seconds: f64, flag: bool) {
    let start = std::time::Instant::now();
    let _ = tokio::time::timeout(std::time::Duration::from_secs_f64(seconds), work).await;
    black_box((desc, start, seconds, flag));
}
pub async fn middle(desc: &str, work: Work, seconds: f64) {
    inner(work, desc, seconds, true).await;
}
fn pointer<F: Future>(_: F) {
    black_box(std::ptr::drop_in_place::<F> as unsafe fn(*mut F));
}
pub fn retain(x: Work, y: Work) {
    pointer(inner(x, "gossip_handle_rpc", 20.0, true));
    pointer(middle("gossip_handle_rpc", y, 20.0));
    black_box(std::ptr::drop_in_place::<Deadline> as unsafe fn(*mut Deadline));
}
