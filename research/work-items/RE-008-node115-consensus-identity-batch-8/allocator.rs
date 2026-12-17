//! Comparison ABI only. The temporary shared library is never loaded.
use std::alloc::{GlobalAlloc, Layout};
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
// SAFETY: Both imports use the same allocator. For the measured size 32
// and alignment 8 the allocator default alignment suffices (flags zero).
fn flags(layout: Layout) -> i32 {
    if layout.align() <= 8 && layout.align() <= layout.size() {
        0
    } else {
        layout.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if flags(l) == 0 {
            unsafe { _rjem_malloc(l.size()) }
        } else {
            unsafe { _rjem_mallocx(l.size(), flags(l)) }
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), flags(l)) }
    }
}
