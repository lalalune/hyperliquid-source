//! Option<Vec<T>> collected from a one-element array of Option<T>, T a 32-byte value.
//! The program is compiled, never run.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box as b;
#[inline(never)]
pub fn c1(x: Option<[u64; 4]>) -> Option<Vec<[u64; 4]>> {
    [x].into_iter().collect()
}
#[inline(never)]
pub fn c4(x: [Option<[u64; 4]>; 2]) -> Option<Vec<[u64; 4]>> {
    x.into_iter().collect()
}
fn main() {
    b(c1 as fn(_) -> _);
    b(c4 as fn(_) -> _);
}
