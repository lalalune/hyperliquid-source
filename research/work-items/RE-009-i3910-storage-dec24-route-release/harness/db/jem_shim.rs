//! Zero-dependency jemalloc-ABI GlobalAlloc shim matching tikv-jemallocator 0.6.0 call shape.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

unsafe extern "C" {
    #[link_name = "free"]
    fn libc_free(p: *mut c_void);
    fn malloc(sz: usize) -> *mut c_void;
    fn calloc(n: usize, sz: usize) -> *mut c_void;
    fn realloc(p: *mut c_void, sz: usize) -> *mut c_void;
}

#[inline(never)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _rjem_sdallocx(p: *mut c_void, sz: usize, flags: c_int) {
    std::hint::black_box((sz, flags)); // the arguments stay visible at every call, as for the C function
    unsafe { libc_free(p); }
}

pub struct JemShim;

unsafe impl GlobalAlloc for JemShim {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { malloc(layout.size()) as *mut u8 }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let flags = if layout.align() <= 8 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as c_int
        };
        unsafe { _rjem_sdallocx(ptr as *mut c_void, layout.size(), flags) };
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { calloc(1, layout.size()) as *mut u8 }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = layout;
        unsafe { realloc(ptr as *mut c_void, new_size) as *mut u8 }
    }
}
