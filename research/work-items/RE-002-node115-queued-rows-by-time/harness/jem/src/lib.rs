//! Adapted from tikv-jemallocator 0.6.0, src/lib.rs (MIT OR Apache-2.0, Copyright (c) 2014 Alex Crichton), without its C library. The `_rjem_*` symbols
//! stay undefined: a harness is only compiled and compared, never run.
#![no_std]
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};
use core::hint::assert_unchecked;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_calloc(n: usize, size: usize) -> *mut c_void;
    fn _rjem_realloc(p: *mut c_void, size: usize) -> *mut c_void;
    fn _rjem_rallocx(p: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(p: *mut c_void, size: usize, flags: c_int);
}
fn flags(align: usize, size: usize) -> c_int {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as c_int }
}
#[derive(Copy, Clone, Default, Debug)]
pub struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe {
            assert_unchecked(l.size() != 0);
            let f = flags(l.align(), l.size());
            (if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) }).cast()
        }
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe {
            assert_unchecked(l.size() != 0);
            let f = flags(l.align(), l.size());
            (if f == 0 { _rjem_calloc(1, l.size()) } else { _rjem_mallocx(l.size(), f | 0x40) }).cast()
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe {
            assert_unchecked(!p.is_null());
            assert_unchecked(l.size() != 0);
            _rjem_sdallocx(p.cast(), l.size(), flags(l.align(), l.size()))
        }
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        unsafe {
            assert_unchecked(l.size() != 0);
            assert_unchecked(n != 0);
            let f = flags(l.align(), n);
            (if f == 0 { _rjem_realloc(p.cast(), n) } else { _rjem_rallocx(p.cast(), n, f) }).cast()
        }
    }
}
