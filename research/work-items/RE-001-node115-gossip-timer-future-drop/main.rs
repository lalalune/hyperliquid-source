//! RE-001 3906 probe for 0x2a95c40 (MIT). Stand-in async state machine: outer (state byte +0x29, upvars [u32; 5] and
//! a bool) awaits inner3 (suspend 3) then inner4 -> inner4b (suspend 4). Each innermost future holds a SleepLike
//! { h: Handle (enum of two Arcs; drop_slow shared from crate up, called through the GOT), e: Entry (0x60 bytes, drop
//! out of line and able to unwind) }. Only sizes, offsets, niche and drop shape are taken from #115.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
pub use up::{HA, HB};
pub enum Handle { A(Arc<HA>), B(Arc<HB>) }
pub struct Entry(pub [u64; 12]);
impl Drop for Entry { #[inline(never)] fn drop(&mut self) { black_box(&mut self.0); if black_box(false) { panic!("entry") } } }
#[repr(C)]
pub struct SleepLike { pub h: Handle, pub e: Entry }
pub struct Never;
impl Future for Never { type Output = (); fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> { Poll::Pending } }
#[inline(never)]
fn make(x: u64) -> SleepLike { black_box(SleepLike { h: if x == 0 { Handle::A(Arc::new(HA([x; 3]))) } else { Handle::B(Arc::new(HB([x; 5]))) }, e: Entry([x; 12]) }) }
async fn inner3(x: u64) { let s = make(x); Never.await; black_box(&s); }
async fn inner4b(x: u64, y: u64) { let s = make(x ^ y); Never.await; black_box(&s); }
async fn inner4(x: u64) { inner4b(x, x + 1).await; }
pub async fn outer(a: [u32; 5], f: bool) { black_box(&a); inner3(a[0] as u64).await; inner4(f as u64).await; black_box(f); }
fn main() {
    up::release_a(black_box(Arc::new(HA([1; 3]))));
    up::release_b(black_box(Arc::new(HB([1; 5]))));
    let f = outer(black_box([1; 5]), black_box(true));
    black_box(&f);
    let b = Box::new(f);
    black_box(b);
}
