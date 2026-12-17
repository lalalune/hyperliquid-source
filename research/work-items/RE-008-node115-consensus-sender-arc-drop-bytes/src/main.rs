//! Rebuild of node 115 drop glue 0x5a56e20: a value holding a tokio UnboundedSender of a 64-byte
//! message and an Arc. The Sender drop (tx_count, Tx::close call, rx_waker wake, Arc<Chan>) is inlined.
use std::hint::black_box;
use std::sync::Arc;
use tokio::sync::mpsc;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use sender_arc_up::*;
pub struct P { pub tx: mpsc::UnboundedSender<M>, pub y: Arc<Y> }
#[inline(never)] pub fn eat(s: P) -> usize { let r = black_box(&s) as *const P as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] pub fn eat2(s: P) -> usize { let r = black_box(&s) as *const P as usize; if black_box(r) == 7 { panic!("y") } r }
#[inline(never)] pub fn eat3(s: P, t: P) -> usize { let r = (black_box(&s) as *const P as usize) + (black_box(&t) as *const P as usize); if black_box(r) == 7 { panic!("z") } r }
fn main() {
    let n = black_box(std::env::args().count() as u64);
    let (tx, mut rx) = chan();
    let mk = || P { tx: tx.clone(), y: Arc::new(Y { v: n.into() }) };
    black_box(eat(mk())); black_box(eat2(mk())); black_box(eat3(mk(), mk()));
    black_box(ky(Arc::new(Y { v: 0.into() }))); black_box(ktx(tx.clone()));
    drop(tx);
    black_box(rx.try_recv().is_ok());
}
