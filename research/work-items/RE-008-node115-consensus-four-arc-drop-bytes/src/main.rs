//! Rebuild of node 115 drop glue 0x5a4e6a0: a value holding four Arc fields, the first two
//! (default) or three (feature abc) inside a nested struct whose drop glue LLVM inlines; feature flat is an unnested control.
//! The Arc payload types live in the upstream path crate four-arc-up; Arc::drop_slow stays
//! out of line and is called through the GOT like in the target.
use std::hint::black_box;
use std::sync::Arc;
use four_arc_up::*;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(any(feature = "abc", feature = "flat")))]
pub struct I { pub a: Arc<A>, pub b: Arc<B> }
#[cfg(not(any(feature = "abc", feature = "flat")))]
pub struct S { pub i: I, pub c: Arc<C>, pub d: Arc<D> }
#[cfg(not(any(feature = "abc", feature = "flat")))]
#[inline(never)]
fn mks(a: Arc<A>, b: Arc<B>, c: Arc<C>, d: Arc<D>) -> S { S { i: I { a, b }, c, d } }

#[cfg(feature = "abc")]
pub struct I { pub a: Arc<A>, pub b: Arc<B>, pub c: Arc<C> }
#[cfg(feature = "abc")]
pub struct S { pub i: I, pub d: Arc<D> }
#[cfg(feature = "abc")]
#[inline(never)]
fn mks(a: Arc<A>, b: Arc<B>, c: Arc<C>, d: Arc<D>) -> S { S { i: I { a, b, c }, d } }

#[cfg(feature = "flat")]
pub struct S { pub a: Arc<A>, pub b: Arc<B>, pub c: Arc<C>, pub d: Arc<D> }
#[cfg(feature = "flat")]
#[inline(never)]
fn mks(a: Arc<A>, b: Arc<B>, c: Arc<C>, d: Arc<D>) -> S { S { a, b, c, d } }

#[inline(never)]
pub fn eat(s: S) -> usize { let r = black_box(&s) as *const S as usize; if black_box(r) == 7 { panic!("x") } r }
#[inline(never)]
pub fn eat2(s: S) -> usize { let r = black_box(&s) as *const S as usize; if black_box(r) == 7 { panic!("y") } r }
#[inline(never)]
pub fn eat3(s: S, t: S) -> usize {
    let r = (black_box(&s) as *const S as usize) + (black_box(&t) as *const S as usize);
    if black_box(r) == 7 { panic!("z") }
    r
}

fn main() {
    let n = black_box(std::env::args().count() as u64);
    let mk = || mks(Arc::new(A { v: vec![n], pad: [n; 100] }), Arc::new(B { v: vec![], pad: [n; 100] }),
                    Arc::new(C { s: String::new(), t: String::new() }), Arc::new(D { s: vec![], pad: [n; 20] }));
    black_box(eat(mk()));
    black_box(eat2(mk()));
    black_box(eat3(mk(), mk()));
    black_box(ka(Arc::new(A { v: vec![n], pad: [n; 100] })) + kb(Arc::new(B { v: vec![], pad: [n; 100] }))
        + kc(Arc::new(C { s: String::new(), t: String::new() })) + kd(Arc::new(D { s: vec![], pad: [n; 20] })));
}
