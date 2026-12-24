//! 0x2aa5320 / 0x2c901a0 (471 B): drop glue of an async fn future with two suspend points. The first awaits the
//! `join` future; the second awaits a nested timer sleep that owns a two-variant scheduler handle. One String is
//! moved conditionally, so it has a drop flag.
use std::hint::black_box;
use std::sync::Arc;
use crate::opaque::*;
use dep::*;
pub enum Handle { A(Arc<P0>), B(Arc<P1>) }
pub struct Sleep { h: Handle, t: Opq<60, 12> }
impl std::future::Future for Sleep {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    }
}
#[inline(never)]
fn timer() -> Sleep { black_box(Sleep { h: Handle::A(Arc::new(P0([0; 1]))), t: opq() }) }
async fn s2(k: [u64; 1]) { black_box(k); timer().await; }
async fn s1(k: [u64; 2]) { black_box(k); s2([0; 1]).await; }
pub async fn outer(k: [u64; 5]) {
    black_box(k);
    let arc: Arc<P2> = black_box(Arc::new(P2([0; 3])));
    let v: [u64; 3] = black_box([0; 3]);
    let s48: String = black_box(String::new());
    let s60: String = black_box(String::new());
    let m: [u64; 5] = black_box([0; 5]);
    let n: u32 = black_box(0);
    let o: u16 = black_box(0);
    loop {
        let p = s60.clone();
        may_panic();
        crate::join::outer(p, 0).await;
        let w: u64 = black_box(0);
        let x: u64 = black_box(0);
        let e: String = black_box(String::new());
        if black_box(false) { drop(e); }
        s1([0; 2]).await;
        black_box((&arc, &s48, &m, v, n, o, w, x));
    }
}
pub fn keep() -> usize { glue1(outer) }
