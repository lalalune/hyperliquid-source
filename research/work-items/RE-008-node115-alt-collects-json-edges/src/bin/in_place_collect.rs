#![allow(dead_code)]
#[path = "../alloc.rs"]
mod alloc;
use std::hint::black_box;
extern "C-unwind" { fn ext_drop(p: *mut u8); }

/// 0x1b0-byte row with an out-of-line drop.
pub struct Row([u64; 54]);
#[inline(never)] fn drop_277ff30(p: *mut u8) { black_box(1usize); unsafe { ext_drop(p) } }
impl Drop for Row { #[inline(always)] fn drop(&mut self) { drop_277ff30(self as *mut Self as *mut u8) } }
/// The collected row: same size, other drop.
pub struct Out([u64; 54]);
#[inline(never)] fn drop_22fdb10(p: *mut u8) { black_box(2usize); unsafe { ext_drop(p) } }
impl Drop for Out { #[inline(always)] fn drop(&mut self) { drop_22fdb10(self as *mut Self as *mut u8) } }
extern "Rust" { fn ext_map(row: &Row, state: &(u64, u64), step: usize) -> Option<Out>; }
// Large, so that `try_fold` stays out of line as in #115.
macro_rules! steps { ($r:ident $s:ident; $($n:literal)*) => {{ $(if let Some(o) = ext_map(&$r, $s, $n) { return Some(o); })* None }} }
#[inline(always)]
unsafe fn convert(r: Row, s: &(u64, u64)) -> Option<Out> { steps!(r s; 1 2 3 4 5 6 7 8 9 10 11 12) }
#[inline(never)]
pub fn collect(v: std::vec::IntoIter<Row>, state: (u64, u64)) -> Vec<Out> { v.filter_map(move |r| unsafe { convert(r, &state) }).collect() }
#[inline(never)] unsafe fn a(p: *mut std::vec::IntoIter<Row>, q: *mut std::vec::IntoIter<Row>) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
#[inline(never)] unsafe fn b(p: *mut Vec<Out>, q: *mut Vec<Out>) { std::ptr::drop_in_place(p); black_box(q); std::ptr::drop_in_place(q) }
fn main() { black_box((collect as *const (), a as *const (), b as *const ())); }
