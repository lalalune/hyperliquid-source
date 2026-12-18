// MIT. Adapted from RE-001-node115-l1map-composite-rows/driver.rs and RE-009-node115-abci-history-promote/growth.rs. Compile only.
//! Stand-in for a tikv-jemallocator style global allocator: malloc for small aligned layouts,
//! mallocx otherwise, sdallocx on free. Its calls become GOT calls in the compiled body.
use std::alloc::{GlobalAlloc, Layout};
pub struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
unsafe extern "C" {
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(layout: Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l);
        if f == 0 {
            unsafe { _rjem_malloc(l.size()) }
        } else {
            unsafe { _rjem_mallocx(l.size(), f) }
        }
    }
    // The default GlobalAlloc resize generates a different shrink_to.
    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let f = flags(unsafe { Layout::from_size_align_unchecked(size, old.align()) });
        if f == 0 {
            unsafe { _rjem_realloc(ptr, size) }
        } else {
            unsafe { _rjem_rallocx(ptr, size, f) }
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}

#[unsafe(no_mangle)]
pub fn keep() {
    rows::keep();
}
