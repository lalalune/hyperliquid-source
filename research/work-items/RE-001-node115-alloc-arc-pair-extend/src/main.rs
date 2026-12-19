//! Vec<X>::extend from a vector of Arc pairs mapped into one variant of a large enum.
//! X is 376 bytes; its other variant starts with a Vec whose capacity niche tags the pair variant.
//! The program is compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as b;
use std::sync::Arc;
pub struct Big {
    s: Vec<u8>,
    rest: [u64; 44],
}
pub enum X {
    A(Big),
    B((Arc<u64>, Arc<u64>)),
}
pub enum Y {
    A(String, [u64; 44]),
    B((Arc<[u8; 32]>, Arc<u32>)),
}
#[inline(never)]
pub fn f1(v: &mut Vec<X>, it: Vec<(Arc<u64>, Arc<u64>)>) {
    v.extend(it.into_iter().map(X::B))
}
#[inline(never)]
pub fn f2(v: &mut Vec<Y>, it: Vec<(Arc<[u8; 32]>, Arc<u32>)>) {
    v.extend(it.into_iter().map(Y::B))
}
#[inline(never)]
pub fn g1(it: Vec<(Arc<u64>, Arc<u64>)>) -> Vec<X> {
    it.into_iter().map(X::B).collect()
}
fn main() {
    b(f1 as fn(_, _));
    b(f2 as fn(_, _));
    b(g1 as fn(_) -> _);
}
