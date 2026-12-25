//! The jemalloc allocator interface of #115: malloc, mallocx and sdallocx.
use std::alloc::{GlobalAlloc, Layout};
use std::num::NonZeroUsize;
extern "C" { fn _rjem_malloc(size: usize) -> *mut u8; fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8; fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32); }
struct Jemalloc;
#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;
#[inline(always)]
fn flags(align: NonZeroUsize, size: usize) -> i32 {
    if align.get() <= 16 && align.get() <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(NonZeroUsize::new_unchecked(l.align()), l.size()) {
            0 => _rjem_malloc(l.size()),
            f => _rjem_mallocx(l.size(), f),
        }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        _rjem_sdallocx(p, l.size(), flags(NonZeroUsize::new_unchecked(l.align()), l.size()))
    }
}
