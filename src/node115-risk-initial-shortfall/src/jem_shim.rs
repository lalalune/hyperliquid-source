// SPDX-License-Identifier: MIT
//! Minimal zero-dependency jemalloc-ABI `GlobalAlloc` shim matching
//! `tikv-jemallocator` 0.6.0 call lowering (`malloc` + `_rjem_sdallocx(p, sz, flags)`)
//! so x86-64 Linux `.rcgu.o` objects cross-compile offline without C toolchains.
//! All reconstructed `risk` logic lives in `lib.rs` under `#![forbid(unsafe_code)]`.

#[cfg(target_os = "linux")]
mod imp {
    use std::alloc::{GlobalAlloc, Layout};
    use std::ffi::{c_int, c_void};

    extern "C" {
        fn _rjem_malloc(sz: usize) -> *mut c_void;
        fn _rjem_calloc(n: usize, sz: usize) -> *mut c_void;
        fn _rjem_realloc(p: *mut c_void, sz: usize) -> *mut c_void;
        fn _rjem_sdallocx(p: *mut c_void, sz: usize, flags: c_int);
    }

    pub struct JemShim;

    unsafe impl GlobalAlloc for JemShim {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            _rjem_malloc(layout.size()) as *mut u8
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            let flags = if layout.align() <= 8 && layout.align() <= layout.size() {
                0
            } else {
                layout.align().trailing_zeros() as c_int
            };
            _rjem_sdallocx(ptr as *mut c_void, layout.size(), flags);
        }

        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            _rjem_calloc(1, layout.size()) as *mut u8
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, _layout: Layout, new_size: usize) -> *mut u8 {
            _rjem_realloc(ptr as *mut c_void, new_size) as *mut u8
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    pub type JemShim = std::alloc::System;
}

pub use imp::JemShim;
