// MIT. Compilation only. GlobalAlloc dispatch using the x86-64 ABI of
// tikv-jemallocator 0.6.0 with prefixed symbols. No allocator linked here.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut c_void;
    fn _rjem_calloc(n: usize, size: usize) -> *mut c_void;
    fn _rjem_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    fn _rjem_mallocx(size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    fn _rjem_sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
}

fn flags(layout: Layout, size: usize) -> c_int {
    if layout.align() <= 16 && layout.align() <= size {
        0
    } else {
        layout.align().trailing_zeros() as c_int
    }
}

pub struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        unsafe { std::hint::assert_unchecked(size > 0) };
        let how = flags(layout, size);
        if how == 0 {
            unsafe { _rjem_malloc(size).cast() }
        } else {
            unsafe { _rjem_mallocx(size, how).cast() }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let size = layout.size();
        unsafe {
            std::hint::assert_unchecked(size > 0 && !ptr.is_null());
            _rjem_sdallocx(ptr.cast(), size, flags(layout, size))
        }
    }
    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let size = layout.size();
        unsafe { std::hint::assert_unchecked(size > 0) };
        let how = flags(layout, size);
        if how == 0 {
            unsafe { _rjem_calloc(1, size).cast() }
        } else {
            unsafe { _rjem_mallocx(size, how | 64).cast() }
        }
    }
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        unsafe { std::hint::assert_unchecked(layout.size() > 0 && size > 0) };
        let how = flags(layout, size);
        if how == 0 {
            unsafe { _rjem_realloc(ptr.cast(), size).cast() }
        } else {
            unsafe { _rjem_rallocx(ptr.cast(), size, how).cast() }
        }
    }
}
