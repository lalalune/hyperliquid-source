//! MIT. Rebuild of node #115 drop glue 0x2ac2bf0 / 0x2ca66b0: the future of an async fn whose
//! upvars are { Option<Vec<u32>>, Arc<W>, Arc<W2>, 24 bytes of Copy data, u16, u8, u8 } and which
//! awaits a 0x10c0-byte future with an out-of-line drop that may unwind. Types are layout stand-ins.
use std::hint::black_box;
use std::sync::Arc;
use up::{W, W2};
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub type Ov = Option<Vec<u32>>;
#[inline(never)] pub fn ov(n: u64) -> Ov { if n > 2 { Some(vec![n as u32]) } else { None } }
pub struct Big(pub [u64; 536]);
impl Drop for Big { #[inline(never)] fn drop(&mut self) { if black_box(&mut self.0)[0] == 7 { panic!("big") } } }
pub struct Inner(pub Big);
impl std::future::Future for Inner {
    type Output = usize;
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<usize> {
        if black_box(self.0 .0[1]) == 3 { std::task::Poll::Ready(1) } else { std::task::Poll::Pending }
    }
}
#[inline(never)] pub fn mk(v: Ov, a: Arc<W>, b: Arc<W2>) -> Inner { black_box((v, a, b)); Inner(Big([black_box(1); 536])) }
pub async fn y(v: Ov, a: Arc<W>, b: Arc<W2>, c: [u64; 3], d: u16, e: u8, f: u8) -> usize {
    black_box((c, d, e, f));
    mk(v, a, b).await
}
#[inline(never)] pub fn eat<Q>(q: Q) -> usize { let r = black_box(&q) as *const Q as usize; if black_box(r) == 7 { panic!("q") } r }
fn main() {
    let n = black_box(std::env::args().count() as u64);
    black_box(eat(y(ov(n), Arc::new(W { f: Box::new(n) }), Arc::new(W2 { f: Box::new(n), n }), [n; 3], n as u16, n as u8, 2)));
    black_box(up::kw(Arc::new(W { f: Box::new(1u8) }))); black_box(up::kw2(Arc::new(W2 { f: Box::new(1u8), n: 1 })));
}
