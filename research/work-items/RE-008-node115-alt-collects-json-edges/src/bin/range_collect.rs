#![allow(dead_code)]
#[path = "../alloc.rs"]
mod alloc;
use std::hint::black_box;

use std::sync::Arc;
/// 24-byte rows of two slices around an ordered index.
#[repr(C)]
pub struct Range { rows: Option<Rows>, rest: [u64; 2] }
#[repr(C)]
pub struct Rows { a: *const [u64; 3], a_end: *const [u64; 3], b: *const [u64; 3], b_end: *const [u64; 3] }
pub type Pair = (Arc<Vec<u8>>, Arc<Vec<u16>>);
extern "Rust" { fn ext_step(r: &mut Range, n: usize); fn ext_next(r: &mut Range) -> Option<(&'static u64, &'static Pair)>; }
// Not marked, but too large to inline, like the function of #115.
macro_rules! steps { ($r:ident; $($n:literal)*) => { $(ext_step($r, $n);)* } }
fn next(r: &mut Range) -> Option<(&'static u64, &'static Pair)> { unsafe { steps!(r; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30); ext_next(r) } }
impl Iterator for Range {
    type Item = (&'static u64, &'static Pair);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> { next(self) }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.rows { Some(r) => unsafe { (r.a_end.offset_from_unsigned(r.a) + r.b_end.offset_from_unsigned(r.b), None) }, None => (0, None) }
    }
}
#[inline(never)]
pub fn collect(r: Range) -> Vec<Pair> { r.map(|(_, v)| v.clone()).collect() }
#[inline(never)] unsafe fn b(p: *mut Vec<Pair>, q: *mut Vec<Pair>) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
#[inline(never)] unsafe fn c(p: *mut Pair, q: *mut Pair) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
#[inline(never)] fn d(p: &mut Vec<Pair>, x: Pair, y: Pair) { p.push(x); black_box(&mut *p); p.push(y) }
fn main() { black_box((collect as *const (), b as *const (), c as *const (), d as *const ())); }
