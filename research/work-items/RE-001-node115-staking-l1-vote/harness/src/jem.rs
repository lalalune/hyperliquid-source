// SPDX-License-Identifier: MIT
//! The node's allocator interface: prefixed jemalloc with sized deallocation.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
    fn _rjem_realloc(p: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(p: *mut u8, size: usize, flags: i32) -> *mut u8;
}

#[inline]
fn flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as i32 }
}

pub struct Jem;
unsafe impl GlobalAlloc for Jem {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l.align(), l.size());
        unsafe { if f == 0 { _rjem_malloc(l.size()) } else { _rjem_mallocx(l.size(), f) } }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l.align(), l.size())) }
    }
    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let f = flags(l.align(), n);
        unsafe { if f == 0 { _rjem_realloc(p, n) } else { _rjem_rallocx(p, n, f) } }
    }
}
