//! Minimal self-contained `GlobalAlloc` adapter matching `tikv-jemallocator` 0.6.0
//! symbol/ABI lowering (`_rjem_je_malloc(size)` and `_rjem_je_sdallocx(ptr, size, 0)`).
//! Only this adapter implements the unsafe `GlobalAlloc` trait; all reconstructed
//! `storage` (`db/src/db_home.rs`, `db/src/prefix_db.rs`, `db/src/typed_db.rs`)
//! logic in `ext.rs`, `cgu16.rs`, and `cgu1.rs` enforces `#![forbid(unsafe_code)]`.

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
