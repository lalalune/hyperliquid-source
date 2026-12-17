//! Minimal self-contained `GlobalAlloc` adapter matching `tikv-jemallocator` 0.6.0
//! symbol/ABI lowering (`_rjem_je_malloc(size)` and `_rjem_je_sdallocx(ptr, size, 0)`).
//! Only this adapter implements the unsafe `GlobalAlloc` trait; all reconstructed
//! `node/src/hl_node.rs` logic in `node_lib.rs`, `hl_deps.rs`, and `driver.rs`
//! enforces `#![forbid(unsafe_code)]`.

#![allow(dead_code)]

use core::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_malloc(size: usize) -> *mut u8 {
    unsafe { malloc(size) }
}

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn _rjem_je_sdallocx(ptr: *mut u8, _size: usize, _flags: i32) {
    unsafe { free(ptr) }
}

pub struct JemallocAbi;

unsafe impl GlobalAlloc for JemallocAbi {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _rjem_je_malloc(layout.size())
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_je_sdallocx(ptr, layout.size(), 0)
    }
}
