// Compile-only model. All storage comes from the corresponding native allocator.
use std::alloc::{GlobalAlloc, Layout};
use std::ptr::NonNull;

extern "C" {
    fn rocksdb_iter_destroy(it: NonNull<u8>);
    fn rocksdb_readoptions_destroy(options: *mut u8);
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct Allocator;

#[global_allocator]
static GLOBAL: Allocator = Allocator;

unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), layout.align().trailing_zeros() as i32)
    }
}

struct Bounds {
    _lower: Option<Vec<u8>>,
    _upper: Option<Vec<u8>>,
    options: *mut u8,
}

impl Drop for Bounds {
    fn drop(&mut self) {
        unsafe { rocksdb_readoptions_destroy(self.options) }
    }
}

pub struct Raw {
    _bounds: Bounds,
    handle: NonNull<u8>,
}

impl Drop for Raw {
    fn drop(&mut self) {
        unsafe { rocksdb_iter_destroy(self.handle) }
    }
}

/// Safety: consumes a live iterator in place exactly once.
#[no_mangle]
pub unsafe fn release(raw: *mut Raw) {
    std::ptr::drop_in_place(raw)
}
