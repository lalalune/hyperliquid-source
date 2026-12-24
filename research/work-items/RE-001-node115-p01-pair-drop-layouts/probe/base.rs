// Global allocator as in tikv-jemallocator 0.6.0 (src/lib.rs), reduced to the four entry points.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::c_int;
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut u8;
    fn _rjem_calloc(n: usize, size: usize) -> *mut u8;
    fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, size: usize, flags: c_int) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: c_int);
}
pub struct Jemalloc;
fn layout_to_flags(align: usize, size: usize) -> c_int {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as c_int }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let flags = layout_to_flags(l.align(), l.size());
        if flags == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), flags) }
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let flags = layout_to_flags(l.align(), l.size());
        if flags == 0 { _rjem_calloc(1, l.size()) } else { _rjem_mallocx(l.size(), flags | 0x40) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        let flags = layout_to_flags(l.align(), l.size());
        _rjem_sdallocx(p, l.size(), flags)
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let flags = layout_to_flags(l.align(), n);
        if flags == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, flags) }
    }
}
