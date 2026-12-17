#![allow(dead_code)]
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::{c_int, c_void};

const ALIGNOF_MAX_ALIGN_T: usize = 16;
const MALLOCX_ZERO: c_int = 0x40;

#[inline]
fn mallocx_align(a: usize) -> c_int {
    a.trailing_zeros() as c_int
}

#[inline]
fn layout_to_flags(align: usize, size: usize) -> c_int {
    if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
        0
    } else {
        mallocx_align(align)
    }
}

unsafe extern "C" {
    fn malloc(size: usize) -> *mut c_void;
    fn calloc(nmemb: usize, size: usize) -> *mut c_void;
    fn realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn free(ptr: *mut c_void);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_malloc(size: usize) -> *mut c_void {
    unsafe { malloc(size) }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_mallocx(size: usize, _flags: c_int) -> *mut c_void {
    unsafe { malloc(size) }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_calloc(nmemb: usize, size: usize) -> *mut c_void {
    unsafe { calloc(nmemb, size) }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe { realloc(ptr, size) }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_rallocx(ptr: *mut c_void, size: usize, _flags: c_int) -> *mut c_void {
    unsafe { realloc(ptr, size) }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_sdallocx(ptr: *mut c_void, _size: usize, _flags: c_int) {
    unsafe { free(ptr) }
}

#[derive(Copy, Clone, Default, Debug)]
pub struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 { core::hint::unreachable_unchecked(); }
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            _rjem_je_malloc(layout.size())
        } else {
            _rjem_je_mallocx(layout.size(), flags)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 { core::hint::unreachable_unchecked(); }
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            _rjem_je_calloc(1, layout.size())
        } else {
            _rjem_je_mallocx(layout.size(), flags | MALLOCX_ZERO)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 { core::hint::unreachable_unchecked(); }
        let flags = layout_to_flags(layout.align(), layout.size());
        _rjem_je_sdallocx(ptr as *mut c_void, layout.size(), flags)
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.size() == 0 || new_size == 0 { core::hint::unreachable_unchecked(); }
        let flags = layout_to_flags(layout.align(), new_size);
        let ptr = if flags == 0 {
            _rjem_je_realloc(ptr as *mut c_void, new_size)
        } else {
            _rjem_je_rallocx(ptr as *mut c_void, new_size, flags)
        };
        ptr as *mut u8
    }
}
