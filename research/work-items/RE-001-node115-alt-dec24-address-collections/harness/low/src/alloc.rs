//! Allocator with the call shape of tikv-jemallocator. The `_rjem_*` symbols stay undefined: the
//! harness is compiled and compared, never run.
use std::alloc::{GlobalAlloc, Layout};

pub struct Jemalloc;

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline(always)]
fn flags(layout: &Layout) -> i32 {
    if layout.align() <= 16 && layout.align() <= layout.size() { 0 } else { layout.align().trailing_zeros() as i32 }
}

unsafe impl GlobalAlloc for Jemalloc {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        match flags(&layout) {
            0 => unsafe { _rjem_malloc(layout.size()) },
            f => unsafe { _rjem_mallocx(layout.size(), f) },
        }
    }
    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags(&layout)) }
    }
}

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
