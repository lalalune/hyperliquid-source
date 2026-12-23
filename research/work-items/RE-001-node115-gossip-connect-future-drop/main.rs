//! RE-001 3906 probe for 0x2c83740 and 0x5a3c2b0 (MIT). Stand-in async state machine: outer keeps a Vec<u32> and 64
//! bytes of plain locals (state byte +0x58) and awaits one of: F3 (suspend 3, drop out of line), f4 -> f4b -> f4c(x, _pad)
//! -> f4d(x) (bool local + drop flag) -> F4e (1176 bytes, drop out of line) (suspend 4), or f5 -> f5b holding a SleepLike
//! { h: Handle (enum of two Arcs; drop_slow shared from crate up, through the GOT), e: Entry } (suspend 5).
//! The global allocator copies tikv-jemallocator 0.6 flag logic and calls mallocx/sdallocx from a stub shared library
//! (je.c) so the frees go through the GOT as in #115. Only sizes, offsets, niche and drop shape are taken from #115.
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
pub use up::{HA, HB};
use std::alloc::{GlobalAlloc, Layout};
#[link(name = "je")]
unsafe extern "C" { fn mallocx(size: usize, flags: i32) -> *mut u8; fn sdallocx(p: *mut u8, size: usize, flags: i32); }
pub struct Je;
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 { if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for Je {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { mallocx(l.size(), layout_to_flags(l.align(), l.size())) } }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) } }
}
#[global_allocator]
static GLOBAL: Je = Je;
pub enum Handle { A(Arc<HA>), B(Arc<HB>) }
pub struct Entry(pub [u64; 12]);
impl Drop for Entry { #[inline(never)] fn drop(&mut self) { black_box(&mut self.0); if black_box(false) { panic!("entry") } } }
#[repr(C)]
pub struct SleepLike { pub h: Handle, pub e: Entry }
pub struct Never;
impl Future for Never { type Output = (); fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> { Poll::Pending } }
pub struct X(pub [u64; 135]);
impl Drop for X { #[inline(never)] fn drop(&mut self) { black_box(&mut self.0); if black_box(false) { panic!("x") } } }
pub struct F3(pub [u64; 4]);
impl Drop for F3 { #[inline(never)] fn drop(&mut self) { black_box(&mut self.0); if black_box(false) { panic!("f3") } } }
impl Future for F3 { type Output = (); fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> { Poll::Pending } }
pub struct Y(pub [u64; 11]);
impl Drop for Y { #[inline(never)] fn drop(&mut self) { black_box(&mut self.0); if black_box(false) { panic!("y") } } }
fn make(x: u64) -> SleepLike { black_box(SleepLike { h: if x == 0 { Handle::A(Arc::new(HA([x; 3]))) } else { Handle::B(Arc::new(HB([x; 5]))) }, e: Entry([x; 12]) }) }
fn mkx(x: u64) -> X { black_box(X([x; 135])) }
pub struct F4e(pub [u64; 147]);
impl Drop for F4e { #[inline(never)] fn drop(&mut self) { black_box(&mut self.0); if black_box(false) { panic!("f4e") } } }
impl Future for F4e { type Output = (); fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> { Poll::Pending } }
#[inline(never)] fn f4e(x: X) -> F4e { let mut a = [0u64; 147]; a[0] = x.0[0]; black_box(&x); black_box(F4e(a)) }
async fn f4d(x: X) { let k = black_box(x.0[1] == 7); if black_box(x.0[0] != 0) { f4e(x).await; } black_box(k); }
async fn f4c(x: X, _pad: [u64; 5]) { f4d(x).await; }
async fn f4b(b: [u64; 6]) { f4c(mkx(b[0]), [b[1]; 5]).await; }
async fn f4(a: [u64; 5]) { f4b([a[0]; 6]).await; }
async fn f5b(c: u64) { let s = make(c); Never.await; black_box(&s); }
async fn f5(a: u64, b: u64) { f5b(a ^ b).await; }
pub async fn outer() {
    let v: Vec<u32> = black_box(Vec::with_capacity(3));
    let c: [u64; 8] = black_box([v.capacity() as u64; 8]);
    match v.capacity() % 3 { 0 => F3([c[1]; 4]).await, 1 => f4([c[2]; 5]).await, _ => f5(c[3], c[4]).await }
    black_box(&v); black_box(&c);
}
fn main() {
    up::release_a(black_box(Arc::new(HA([1; 3]))));
    up::release_b(black_box(Arc::new(HB([1; 5]))));
    let f = outer();
    black_box(&f);
    let b = Box::new(f);
    black_box(b);
}
