// SPDX-License-Identifier: MIT
//! Test allocator adapter for Linux x86-64 only. Keep the three allocator
//! call boundaries while delegating to libc for the local test process.
unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn posix_memalign(p: *mut *mut u8, align: usize, size: usize) -> i32;
    fn free(p: *mut u8);
}
#[no_mangle]
unsafe extern "C" fn _rjem_malloc(size: usize) -> *mut u8 {
    count(malloc(size))
}
#[no_mangle]
unsafe extern "C" fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8 {
    let mut p = std::ptr::null_mut();
    let align = (1usize << flags).max(8);
    if posix_memalign(&mut p, align, size) == 0 {
        count(p)
    } else {
        std::ptr::null_mut()
    }
}
#[no_mangle]
unsafe extern "C" fn _rjem_sdallocx(p: *mut u8, _size: usize, _flags: i32) {
    LIVE.fetch_sub(1, Ordering::Relaxed);
    free(p)
}

use std::sync::atomic::{AtomicUsize, Ordering};
static LIVE: AtomicUsize = AtomicUsize::new(0);
fn count(ptr: *mut u8) -> *mut u8 {
    if !ptr.is_null() {
        LIVE.fetch_add(1, Ordering::Relaxed);
    }
    ptr
}
pub fn live() -> usize {
    LIVE.load(Ordering::Relaxed)
}
