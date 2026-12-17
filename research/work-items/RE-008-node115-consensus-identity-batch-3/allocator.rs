//! Object-only jemalloc ABI for the formatter comparison. Never linked or run.
use std::alloc::{GlobalAlloc, Layout};
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
// SAFETY: The same jemalloc API receives size and log2 alignment on both paths.
// The only measured layout here is a nonempty byte allocation (flags zero).
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(l.size(), l.align().trailing_zeros() as i32) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), l.align().trailing_zeros() as i32) }
    }
}
