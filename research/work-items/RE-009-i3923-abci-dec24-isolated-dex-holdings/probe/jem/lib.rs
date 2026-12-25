//! Global allocator with the jemalloc calls node #115 makes. Declarations only; nothing here is run.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_calloc(count: usize, size: usize) -> *mut c_void;
    fn _rjem_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn _rjem_rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
}

const ZERO: c_int = 0x40;

fn flags(align: usize, size: usize) -> c_int {
    if align <= 16 && align <= size { 0 } else { align.trailing_zeros() as c_int }
}

pub struct Jem;

unsafe impl GlobalAlloc for Jem {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe {
            std::hint::assert_unchecked(l.size() != 0);
            match flags(l.align(), l.size()) {
                0 => _rjem_malloc(l.size()) as *mut u8,
                f => _rjem_mallocx(l.size(), f) as *mut u8,
            }
        }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        unsafe {
            std::hint::assert_unchecked(l.size() != 0);
            match flags(l.align(), l.size()) {
                0 => _rjem_calloc(1, l.size()) as *mut u8,
                f => _rjem_mallocx(l.size(), f | ZERO) as *mut u8,
            }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe {
            std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
            _rjem_sdallocx(p as *mut c_void, l.size(), flags(l.align(), l.size()))
        }
    }

    #[inline]
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        unsafe {
            std::hint::assert_unchecked(l.size() != 0 && size != 0);
            match flags(l.align(), size) {
                0 => _rjem_realloc(p as *mut c_void, size) as *mut u8,
                f => _rjem_rallocx(p as *mut c_void, size, f) as *mut u8,
            }
        }
    }
}
