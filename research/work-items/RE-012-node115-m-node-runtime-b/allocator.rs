// Compile-only model of the sized deallocation ABI.
use std::alloc::{GlobalAlloc, Layout};

struct SizedFree;
extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn posix_memalign(out: *mut *mut u8, align: usize, size: usize) -> i32;
    fn release_sized(ptr: *mut u8, size: usize, log_align: u32);
}

unsafe impl GlobalAlloc for SizedFree {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 16 {
            return malloc(layout.size());
        }
        let mut ptr = std::ptr::null_mut();
        if posix_memalign(&mut ptr, layout.align(), layout.size()) != 0 {
            return std::ptr::null_mut();
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let align = layout.align();
        let flag = if align <= 16 && align <= layout.size() {
            0
        } else {
            align.trailing_zeros()
        };
        release_sized(ptr, layout.size(), flag)
    }
}

#[global_allocator]
static ALLOCATOR: SizedFree = SizedFree;
