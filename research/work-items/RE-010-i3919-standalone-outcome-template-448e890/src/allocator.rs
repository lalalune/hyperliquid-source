// Object-only jemalloc ABI declarations. Tests use Rust's system allocator.
use std::alloc::{GlobalAlloc, Layout};

extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

// SAFETY: mallocx and sdallocx use the same size and MALLOCX_LG_ALIGN
// encoding. GlobalAlloc supplies nonzero sizes and power-of-two alignments.
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), layout.align().trailing_zeros() as i32)
    }
}
