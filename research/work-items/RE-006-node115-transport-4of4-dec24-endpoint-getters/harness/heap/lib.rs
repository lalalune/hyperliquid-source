//! jemalloc as the global allocator: declarations only, nothing is linked.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" { fn malloc(n: usize) -> *mut u8; fn mallocx(n: usize, f: i32) -> *mut u8; fn calloc(a: usize, b: usize) -> *mut u8; fn sdallocx(p: *mut u8, n: usize, f: i32); fn rallocx(p: *mut u8, n: usize, f: i32) -> *mut u8; fn realloc(p: *mut u8, n: usize) -> *mut u8; }
pub struct J;
#[inline(always)] fn fl(a: usize, s: usize) -> i32 { if a <= 16 && a <= s { 0 } else { a.trailing_zeros() as i32 } }
unsafe impl GlobalAlloc for J {
    #[inline] unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { let f = fl(l.align(), l.size()); if f == 0 { malloc(l.size()) } else { mallocx(l.size(), f) } } }
    #[inline] unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { unsafe { let f = fl(l.align(), l.size()); if f == 0 { calloc(1, l.size()) } else { mallocx(l.size(), f | 0x40) } } }
    #[inline] unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { sdallocx(p, l.size(), fl(l.align(), l.size())) } }
    #[inline] unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 { unsafe { let f = fl(l.align(), n); if f == 0 { realloc(p, n) } else { rallocx(p, n, f) } } }
}
