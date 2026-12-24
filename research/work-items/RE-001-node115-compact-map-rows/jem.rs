// MIT. Allocator interface adapted from RE-001-node115-oracle-row-cleanup.
//! Stand-in for a tikv-jemallocator style global allocator: malloc for small aligned layouts,
//! mallocx otherwise, sdallocx on free. Its calls become GOT calls in the compiled body.
use std::alloc::{GlobalAlloc, Layout};
pub struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
unsafe extern "C" {
    fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8;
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
    unsafe fn realloc(&self, p: *mut u8, old: Layout, new_size: usize) -> *mut u8 {
        if old.align() <= 16 && old.align() <= new_size {
            return unsafe { _rjem_realloc(p, new_size) };
        }
        let new = unsafe { Layout::from_size_align_unchecked(new_size, old.align()) };
        let dest = unsafe { self.alloc(new) };
        if !dest.is_null() {
            unsafe {
                std::ptr::copy_nonoverlapping(p, dest, old.size().min(new_size));
                self.dealloc(p, old);
            }
        }
        dest
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}
