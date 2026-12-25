//! RE-009 #3923. Global allocator with the jemalloc entry points that node #115 calls. MIT. Never linked or run.
use std::alloc::{GlobalAlloc, Layout};

pub struct Jemalloc;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_calloc(count: usize, size: usize) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
}

/// 0 while the default alignment is enough, otherwise the logarithm of the alignment.
#[inline(always)]
fn flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l.align(), l.size()) {
            0 => unsafe { _rjem_malloc(l.size()) },
            f => unsafe { _rjem_mallocx(l.size(), f) },
        }
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        match flags(l.align(), l.size()) {
            0 => unsafe { _rjem_calloc(1, l.size()) },
            f => unsafe { _rjem_mallocx(l.size(), f | 0x40) },
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        match flags(l.align(), size) {
            0 => unsafe { _rjem_realloc(p, size) },
            f => unsafe { _rjem_rallocx(p, size, f) },
        }
    }
}
