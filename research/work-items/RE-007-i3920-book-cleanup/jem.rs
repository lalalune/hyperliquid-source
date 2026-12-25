// MIT. Allocator ABI from RE-008-node115-l1map-entry-layouts/candidate.rs, compile only.
//! Stand-in for a tikv-jemallocator style global allocator: malloc for small aligned layouts,
//! mallocx otherwise, sdallocx on free. Its calls become GOT calls in the compiled body.
use std::alloc::{GlobalAlloc, Layout};
pub struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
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
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, n: usize) -> *mut u8 {
        let f = if layout.align() <= 16 && layout.align() <= n {
            0
        } else {
            layout.align().trailing_zeros() as i32
        };
        if f == 0 {
            unsafe { _rjem_realloc(p, n) }
        } else {
            unsafe { _rjem_rallocx(p, n, f) }
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}
