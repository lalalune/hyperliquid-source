//! Global allocator with the call shape of tikv-jemallocator: the crate states what a caller may assume about sizes and pointers.
#![no_std]
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};
use core::hint::unreachable_unchecked;

#[inline(always)]
fn flags(align: usize, size: usize) -> c_int {
    if align <= 16 && align <= size { 0 } else { jem_sys::align_flag(align) }
}

macro_rules! assume {
    ($fact:expr) => {
        if !($fact) {
            unreachable_unchecked()
        }
    };
}

pub struct JemAlloc;

unsafe impl GlobalAlloc for JemAlloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        assume!(l.size() != 0);
        let f = flags(l.align(), l.size());
        (if f == 0 { jem_sys::malloc(l.size()) } else { jem_sys::mallocx(l.size(), f) }) as *mut u8
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        assume!(l.size() != 0);
        let f = flags(l.align(), l.size());
        (if f == 0 { jem_sys::calloc(1, l.size()) } else { jem_sys::mallocx(l.size(), f | jem_sys::ZERO) }) as *mut u8
    }
    #[inline]
    unsafe fn dealloc(&self, at: *mut u8, l: Layout) {
        assume!(!at.is_null());
        assume!(l.size() != 0);
        jem_sys::sdallocx(at as *mut c_void, l.size(), flags(l.align(), l.size()))
    }
    #[inline]
    unsafe fn realloc(&self, at: *mut u8, l: Layout, size: usize) -> *mut u8 {
        assume!(l.size() != 0);
        assume!(size != 0);
        let f = flags(l.align(), size);
        (if f == 0 { jem_sys::realloc(at as *mut c_void, size) } else { jem_sys::rallocx(at as *mut c_void, size, f) }) as *mut u8
    }
}
