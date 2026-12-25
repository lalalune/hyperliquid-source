//! Allocator with the call shape of tikv-jemallocator 0.6.0. Only declared, never linked or run.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(p: *mut c_void, size: usize, flags: c_int);
}
fn flags(l: Layout) -> c_int {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as c_int }
}
pub struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l);
        (if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) }) as *mut u8
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p.cast(), l.size(), flags(l))
    }
}
