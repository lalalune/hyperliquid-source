//! Rebuild of node 115 drop glue 0x5a555c0: R holds a tokio UnboundedReceiver of a 64-byte message
//! and an Arc of an 8-byte value; the receiver drop stays out of line. P (Sender + Arc) is kept
//! from RE-008-node115-consensus-sender-arc-drop-bytes so both channel ends are instantiated.
use std::hint::black_box;
use std::sync::Arc;
use tokio::sync::mpsc;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use receiver_arc_up::*;
pub struct P { pub tx: mpsc::UnboundedSender<M>, pub y: Arc<Y> }
#[inline(never)] pub fn eat(s: P) -> usize { let r = black_box(&s) as *const P as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] pub fn eat2(s: P) -> usize { let r = black_box(&s) as *const P as usize; if black_box(r) == 7 { panic!("y") } r }
#[inline(never)] pub fn eat3(s: P, t: P) -> usize { let r = (black_box(&s) as *const P as usize) + (black_box(&t) as *const P as usize); if black_box(r) == 7 { panic!("z") } r }
pub struct R { pub rx: mpsc::UnboundedReceiver<M>, pub y: Arc<Y> }
#[inline(never)] pub fn eatr(s: R) -> usize { let r = black_box(&s) as *const R as usize; if black_box(r) == 7 { panic!("r") } r }
#[inline(never)] pub fn eatr2(s: R, t: R) -> usize { let r = (black_box(&s) as *const R as usize) + (black_box(&t) as *const R as usize); if black_box(r) == 7 { panic!("q") } r }
fn main() {
    let n = black_box(std::env::args().count() as u64);
    let (tx, mut rx) = chan();
    let mk = || P { tx: tx.clone(), y: Arc::new(Y { v: n.into() }) };
    black_box(eat(mk())); black_box(eat2(mk())); black_box(eat3(mk(), mk()));
    black_box(ky(Arc::new(Y { v: 0.into() }))); black_box(ktx(tx.clone()));
    drop(tx);
    black_box(rx.try_recv().is_ok());
    let mr = || { let (_t, r) = chan(); R { rx: r, y: Arc::new(Y { v: n.into() }) } };
    black_box(eatr(mr())); black_box(eatr2(mr(), mr())); black_box(eatr(R { rx, y: Arc::new(Y { v: 1.into() }) }));
}
