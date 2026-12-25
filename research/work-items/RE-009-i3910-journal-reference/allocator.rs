// Compile-only allocator bindings. Tests use the system allocator.
use std::alloc::{GlobalAlloc, Layout};

unsafe extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8;
}

struct Jemalloc;

fn flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        match flags(l.align(), l.size()) {
            0 => unsafe { malloc(l.size()) },
            f => unsafe { mallocx(l.size(), f) },
        }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        match flags(l.align(), size) {
            0 => unsafe { realloc(p, size) },
            f => unsafe { rallocx(p, size, f) },
        }
    }
}

#[cfg_attr(not(test), global_allocator)]
#[cfg_attr(test, allow(dead_code))]
static ALLOCATOR: Jemalloc = Jemalloc;
