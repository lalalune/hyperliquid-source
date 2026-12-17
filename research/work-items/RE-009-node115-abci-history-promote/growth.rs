// Adapted from RE-009-node115-abci-round-outcome-map/probe/alloc.rs (MIT).
// Keep the reallocation paths visible to the compiler. Object-only probe.
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }
    unsafe fn realloc(&self, ptr: *mut u8, old: Layout, size: usize) -> *mut u8 {
        let new = unsafe { Layout::from_size_align_unchecked(size, old.align()) };
        match flags(new) {
            0 => unsafe { realloc(ptr, size) },
            f => unsafe { rallocx(ptr, size, f) },
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l)) }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;
