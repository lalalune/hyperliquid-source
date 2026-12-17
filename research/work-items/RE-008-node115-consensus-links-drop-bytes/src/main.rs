//! Rebuild of node 115 drop glue 0x5a3aaf0, drop_in_place::<Links>: the numbered sender's Counted drop
//! is inlined (tx_count, Tx::close, rx_waker wake, Arc<Chan>, counter); the plain one is called.
use links_up::*;
use std::hint::black_box;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[inline(never)] pub fn eat_l(s: Links) -> usize { let r = black_box(&s) as *const Links as usize; if black_box(r) == 7 { panic!("l") } r }
#[inline(never)] pub fn eat_l2(s: Links) -> usize { let r = black_box(&s) as *const Links as usize; if black_box(r) == 7 { panic!("l2") } r }
#[inline(never)] pub fn eat_c(s: Counted<UnboundedSender<Frame>>) -> usize { let r = black_box(&s) as *const _ as usize; if black_box(r) == 7 { panic!("c") } r }
#[inline(never)] pub fn eat_c2(s: Counted<UnboundedSender<Frame>>) -> usize { let r = black_box(&s) as *const _ as usize; if black_box(r) == 7 { panic!("c2") } r }
fn main() {
    let (tf, _rf) = chan_f();
    let (tn, _rn) = chan_n();
    let cnt = Arc::new(AtomicU64::new(0));
    black_box(kn(tn.clone()));
    black_box(kf(tf.clone()));
    black_box(kc(cnt.clone()));
    let mkl = || Links { numbered: Counted { end: tn.clone(), counter: cnt.clone() }, fixed: [0; 3], plain: Counted { end: tf.clone(), counter: cnt.clone() } };
    black_box(eat_l(mkl()));
    black_box(eat_l2(mkl()));
    black_box(eat_c(Counted { end: tf.clone(), counter: cnt.clone() }));
    black_box(eat_c2(Counted { end: tf.clone(), counter: cnt.clone() }));
}
