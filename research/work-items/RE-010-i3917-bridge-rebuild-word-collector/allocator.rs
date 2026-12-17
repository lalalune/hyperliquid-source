//! Support crate, not reconstruction: a global allocator with the call shape of
//! tikv-jemallocator 0.6.0 (`malloc`/`mallocx`/`calloc`/`rallocx`/`sdallocx`), so that the
//! allocator shim inlines into reconstructed bodies the way it does in node #115.
//! The symbols are never linked or executed here; only the post-LTO object is inspected.
#![no_std]
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;

extern "C" {
    #[link_name = "_rjem_malloc"]
    fn malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    fn mallocx(size: usize, flags: i32) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    fn calloc(number: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    fn rallocx(ptr: *mut c_void, size: usize, flags: i32) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"]
    fn sdallocx(ptr: *mut c_void, size: usize, flags: i32);
}

const ALIGNOF_MAX_ALIGN_T: usize = 16;
const MALLOCX_ZERO: i32 = 0x40;

#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

pub struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        core::hint::assert_unchecked(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 { malloc(layout.size()) } else { mallocx(layout.size(), flags) };
        ptr as *mut u8
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        core::hint::assert_unchecked(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 { calloc(1, layout.size()) } else { mallocx(layout.size(), flags | MALLOCX_ZERO) };
        ptr as *mut u8
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        core::hint::assert_unchecked(!ptr.is_null());
        core::hint::assert_unchecked(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        sdallocx(ptr as *mut c_void, layout.size(), flags)
    }
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        core::hint::assert_unchecked(layout.size() != 0);
        core::hint::assert_unchecked(new_size != 0);
        let flags = layout_to_flags(layout.align(), new_size);
        let ptr = if flags == 0 { realloc(ptr as *mut c_void, new_size) } else { rallocx(ptr as *mut c_void, new_size, flags) };
        ptr as *mut u8
    }
}
