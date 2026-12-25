//! Boundaries of 0x2bbfd50: other functions of the node, jemalloc and the metadata layout. MIT.
use std::hint::black_box;
unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
/// jemalloc entry points as in the node. Only declared: the comparison build is not linked.
pub struct Jemalloc;
unsafe impl std::alloc::GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), 0) }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), 0) }
    }
}
/// Zero for a value that is not finite, otherwise the value clamped to the range.
pub fn finite_clamp(v: f64, lo: f64, hi: f64) -> f64 { if !v.is_finite() { 0.0 } else if v < lo || v > hi { v.clamp(lo, hi) } else { v } }
#[repr(C)]
pub struct Spot { pub base: usize, pub quote: usize, pub rest: [u64; 2] }
#[repr(C)]
pub struct Meta2 { pub spots: Vec<Spot>, pub tokens: Vec<[u64; 43]> }
/// Boundary for 0x3c49360.
#[inline(never)]
pub fn reference(m: &Meta2, token: usize) -> u64 { black_box(m); black_box(token as u64) }
/// Boundary for 0x3c49220.
#[inline(never)]
pub fn wei(m: &Meta2, token: usize, n: u64) -> u64 { black_box((m, token)); black_box(n) }
