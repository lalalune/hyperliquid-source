//! Minimal jemalloc symbol shim matching tikv-jemallocator 0.6.0 calls (compiled to objects only, never linked).
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_calloc(n: usize, size: usize) -> *mut u8;
    fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}

fn flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

pub struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if l.size() == 0 {
            unsafe { core::hint::unreachable_unchecked() };
        }
        let f = flags(l.align(), l.size());
        if f == 0 {
            unsafe { _rjem_malloc(l.size()) }
        } else {
            unsafe { _rjem_mallocx(l.size(), f) }
        }
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        if l.size() == 0 {
            unsafe { core::hint::unreachable_unchecked() };
        }
        let f = flags(l.align(), l.size());
        if f == 0 {
            unsafe { _rjem_calloc(1, l.size()) }
        } else {
            unsafe { _rjem_mallocx(l.size(), f | 0x40) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if p.is_null() || l.size() == 0 {
            unsafe { core::hint::unreachable_unchecked() };
        }
        unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if l.size() == 0 || n == 0 {
            unsafe { core::hint::unreachable_unchecked() };
        }
        let f = flags(l.align(), n);
        if f == 0 {
            unsafe { _rjem_realloc(p, n) }
        } else {
            unsafe { _rjem_rallocx(p, n, f) }
        }
    }
}
