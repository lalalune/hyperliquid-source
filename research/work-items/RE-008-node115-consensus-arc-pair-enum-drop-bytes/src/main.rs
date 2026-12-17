//! Rebuild of node 115 drop glues 0x5a51340 and 0x5a516f0: Q, a pair of Arcs whose second
//! drop_slow cannot unwind, and E, an enum whose first variant holds Q and whose second variant
//! holds another Arc after the null-pointer niche.
use std::hint::black_box;
use std::sync::Arc;
use arc_pair_up::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Q { pub m: Arc<W>, pub y: Arc<Y> }
#[inline(never)] pub fn eat(s: Q) -> usize { let r = black_box(&s) as *const Q as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] pub fn eat2(s: Q) -> usize { let r = black_box(&s) as *const Q as usize; if black_box(r) == 7 { panic!("y") } r }
#[inline(never)] pub fn eat3(s: Q, t: Q) -> usize { let r = (black_box(&s) as *const Q as usize) + (black_box(&t) as *const Q as usize); if black_box(r) == 7 { panic!("z") } r }
pub enum E { A(Q), B(Arc<V>) }
#[inline(never)] pub fn eate(s: E) -> usize { let r = black_box(&s) as *const E as usize; if black_box(r) == 7 { panic!("e") } r }
#[inline(never)] pub fn eate2(s: E, t: E) -> usize { let r = (black_box(&s) as *const E as usize) + (black_box(&t) as *const E as usize); if black_box(r) == 7 { panic!("f") } r }
fn main() {
    let n = black_box(std::env::args().count() as u64);
    let mk = || Q { m: Arc::new(W { f: Box::new(n) }), y: Arc::new(Y { v: n.into() }) };
    black_box(eat(mk())); black_box(eat2(mk())); black_box(eat3(mk(), mk()));
    let me = |k: u64| if k % 2 == 0 { E::A(mk()) } else { E::B(Arc::new(V { v: (k as u32).into() })) };
    black_box(eate(me(n))); black_box(eate2(me(n + 1), me(n)));
    black_box(kv(Arc::new(V { v: 0.into() })));
    black_box(ky(Arc::new(Y { v: 0.into() }))); black_box(kw(Arc::new(W { f: Box::new(1u8) })));
}
