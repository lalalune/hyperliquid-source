//! Rebuild of node 115 drop glue 0x5a41a80: Outer { f: F, inner: Inner { e: E, g: G } } where E is a
//! u8-tagged enum of two Arcs; the drops of F, G and (on the unwind path) Inner stay out of line.
use std::hint::black_box;
use std::sync::Arc;
use std::collections::{BTreeMap, HashMap};
use nested_enum_up::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct F { pub a: Vec<String>, pub b: HashMap<u64, String>, pub c: BTreeMap<u64, Vec<u8>> }
pub struct G { pub s: Vec<String>, pub m: BTreeMap<u64, String>, pub h: HashMap<u64, Vec<u64>> }
pub enum E { A(Arc<W>), B(Arc<V>) }
pub struct Inner { pub e: E, pub g: G }
pub struct Outer { pub f: F, pub inner: Inner }
#[inline(never)] pub fn mf(n: u64) -> F { F { a: vec![format!("{n}")], b: HashMap::new(), c: BTreeMap::new() } }
#[inline(never)] pub fn mg(n: u64) -> G { G { s: vec![format!("{n}")], m: BTreeMap::new(), h: HashMap::new() } }
#[inline(never)] pub fn me(n: u64) -> E { if n % 2 == 0 { E::A(Arc::new(W { f: Box::new(n) })) } else { E::B(Arc::new(V { v: (n as u32).into() })) } }
#[inline(never)] pub fn eat(s: Outer) -> usize { let r = black_box(&s) as *const Outer as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)] pub fn eat2(s: Outer, t: Outer) -> usize { let r = (black_box(&s) as *const Outer as usize) + (black_box(&t) as *const Outer as usize); if black_box(r) == 7 { panic!("y") } r }
#[inline(never)] pub fn eatf(s: F) -> usize { let r = black_box(&s) as *const F as usize; if black_box(r) == 7 { panic!("f") } r }
#[inline(never)] pub fn eatg(s: G) -> usize { let r = black_box(&s) as *const G as usize; if black_box(r) == 7 { panic!("g") } r }
#[inline(never)] pub fn eati(s: Inner) -> usize { let r = black_box(&s) as *const Inner as usize; if black_box(r) == 7 { panic!("i") } r }
fn main() {
    let n = black_box(std::env::args().count() as u64);
    let mk = |k: u64| Outer { f: mf(k), inner: Inner { e: me(k), g: mg(k) } };
    black_box(eat(mk(n))); black_box(eat2(mk(n + 1), mk(n)));
    black_box(eatf(mf(n))); black_box(eatg(mg(n))); black_box(eati(Inner { e: me(n), g: mg(n) }));
    black_box(kw(Arc::new(W { f: Box::new(1u8) }))); black_box(kv(Arc::new(V { v: 0.into() })));
}
