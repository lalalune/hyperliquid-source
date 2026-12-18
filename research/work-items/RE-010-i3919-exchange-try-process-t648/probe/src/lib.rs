//! RE-010 probe (MIT): core::iter::adapters::try_process collecting Result<T, E> items of an in-place
//! Map<vec::IntoIter<T>, F> into Result<Vec<T>, E>, node 115 FDEs 0x50f9a90 and 0x50fb4e0 (exact copies,
//! called from exchange outcome code 0x55556a0 and 0x55581e0). T is a 648-byte layout stand-in whose drop
//! is out of line (target: drop_in_place 0x5b13310); E is a fieldless stand-in with 37 variants (the
//! residual None niche is 0x25). The allocator forwards like tikv-jemallocator (sized free); the
//! jemalloc symbols stay unresolved and nothing is executed. Names are invented.
use std::hint::black_box;
pub struct T(pub [u64; 81]);
impl Drop for T {
    #[inline(never)]
    fn drop(&mut self) { black_box(&mut self.0); }
}
pub enum E { V0,V1,V2,V3,V4,V5,V6,V7,V8,V9,V10,V11,V12,V13,V14,V15,V16,V17,V18,V19,V20,V21,V22,V23,V24,V25,V26,V27,V28,V29,V30,V31,V32,V33,V34,V35,V36 }
#[inline(never)]
fn step(t: T, a: &u64, b: &u64) -> Result<T, E> {
    if *a > *b { Err(E::V5) } else { Ok(t) }
}
#[inline(never)]
fn settle(v: Vec<T>, a: &u64, b: &u64) -> Result<Vec<T>, E> {
    v.into_iter().map(|t| step(t, a, b)).collect()
}
#[unsafe(no_mangle)]
pub fn zz(v: Vec<T>, a: &u64, b: &u64) -> usize { match settle(v, a, b) { Ok(v) => v.len(), Err(_) => 0 } }

use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}
pub struct Je;
unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}
#[global_allocator]
static A: Je = Je;

