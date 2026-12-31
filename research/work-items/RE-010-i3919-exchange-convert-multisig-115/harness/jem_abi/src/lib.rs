//! Minimal FFI-only ABI shim for jemalloc symbols (`_rjem_malloc`, `_rjem_sdallocx`, etc.).
//! Compiled into relocatable objects for static inspection only; never linked or executed.
#![allow(dead_code)]

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;

unsafe extern "C" {
    #[link_name = "_rjem_malloc"]
    fn malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    fn calloc(number: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    fn mallocx(size: usize, flags: i32) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    fn rallocx(ptr: *mut c_void, size: usize, flags: i32) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"]
    fn sdallocx(ptr: *mut c_void, size: usize, flags: i32);
}

const ALIGNOF_MAX_ALIGN_T: usize = 16;

fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

macro_rules! assume {
    ($e:expr) => {
        debug_assert!($e);
        if !($e) {
            core::hint::unreachable_unchecked();
        }
    };
}

#[derive(Copy, Clone, Default, Debug)]
pub struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            assume!(layout.size() != 0);
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                malloc(layout.size())
            } else {
                mallocx(layout.size(), flags)
            };
            ptr as *mut u8
        }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe {
            assume!(layout.size() != 0);
            let flags = layout_to_flags(layout.align(), layout.size());
            let ptr = if flags == 0 {
                calloc(1, layout.size())
            } else {
                mallocx(layout.size(), flags | 0x40)
            };
            ptr as *mut u8
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            assume!(!ptr.is_null());
            assume!(layout.size() != 0);
            let flags = layout_to_flags(layout.align(), layout.size());
            sdallocx(ptr as *mut c_void, layout.size(), flags)
        }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        unsafe {
            assume!(layout.size() != 0);
            assume!(new_size != 0);
            let flags = layout_to_flags(layout.align(), new_size);
            let ptr = if flags == 0 {
                realloc(ptr as *mut c_void, new_size)
            } else {
                rallocx(ptr as *mut c_void, new_size, flags)
            };
            ptr as *mut u8
        }
    }
}
