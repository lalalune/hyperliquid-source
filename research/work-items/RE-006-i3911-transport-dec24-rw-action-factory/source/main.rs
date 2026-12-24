//! Link root with the jemalloc call shapes of #115. Never executed.
use std::alloc::{GlobalAlloc, Layout};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

/// As in tikv-jemallocator: natural alignments need no flag.
#[inline(always)]
fn flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}

// SAFETY: compile-only adapter; each call forwards the layout unchanged.
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match flags(&layout) {
            0 => _rjem_malloc(layout.size()),
            f => _rjem_mallocx(layout.size(), f),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), flags(&layout))
    }
}

fn main() {
    std::hint::black_box(locks::factory as *const ());
}
