#![allow(dead_code)]
//! Drop glue of a boxed order-book row (node 115 0x5948250), with layout-equivalent stand-in types.
//! Compiled only, never run. MIT.
use std::alloc::{GlobalAlloc, Layout};
extern "C" { fn _rjem_malloc(s: usize) -> *mut u8; fn _rjem_mallocx(s: usize, f: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, s: usize, f: i32); }
struct J;
#[inline] fn fl(l: &Layout) -> i32 { if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
  #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { let f = fl(&l); if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
  #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { _rjem_sdallocx(p, l.size(), fl(&l)) }
}
#[global_allocator] static G: J = J;
type H = [u8; 32];
/// 26 unit values with the String payload at index 2: the niche encoding keeps slot i64::MIN + 2 free,
/// and Option adds None at i64::MIN + 0x1b (node: movabs MIN+2; or 0x19).
pub enum Kind { V0, V1, S(String), V3, V4, V5, V6, V7, V8, V9, V10, V11, V12, V13, V14, V15, V16, V17, V18, V19, V20, V21, V22, V23, V24, V25, V26 }
/// Two-variant enums with a u64 tag: their tag niche (2^64 - 2) outranks a Vec capacity niche, so rustc
/// puts them first even when a Vec field is declared (and dropped) before them.
pub enum K<const N: usize> { A([u64; N]), B([u64; N]) }
pub struct Leg { k: K<4>, v: Option<Vec<H>> }
pub struct Half { a: Option<Vec<H>>, b: Option<Leg>, m: Option<K<8>>, c: [u64; 16] }
pub struct Row { k: K<5>, s1: Half, s2: Half, x: u64 }
pub struct Outer { e: Option<Kind>, t: Option<Row>, z: [u64; 3] }
const _: () = assert!(std::mem::size_of::<Row>() == 0x278 && std::mem::size_of::<Half>() == 0x120 && std::mem::size_of::<Outer>() == 0x2a8);
#[used] #[no_mangle] static K0: unsafe fn(*mut Outer) = std::ptr::drop_in_place::<Outer>;
fn main() {}
