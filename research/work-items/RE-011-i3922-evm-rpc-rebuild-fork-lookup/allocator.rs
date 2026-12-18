// MIT; compiler call-shape boundary only, not target allocator recovery.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
}
#[inline(never)]
#[unsafe(no_mangle)]
unsafe extern "C" fn _rjem_sdallocx(ptr: *mut u8, _size: usize, _flags: i32) {
    unsafe { free(ptr) }
}
pub struct Boundary;
unsafe impl GlobalAlloc for Boundary {
    #[inline(always)]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { malloc(layout.size()) }
    }
    #[inline(always)]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let flags = if layout.align() > 16 || layout.align() > layout.size() {
            layout.align().trailing_zeros() as i32
        } else { 0 };
        unsafe { _rjem_sdallocx(ptr, layout.size(), flags) }
    }
}
