// Compile to a relocatable object only. No allocator is linked or run.
use dex_registry::registry::Pdi;
#[path = "../../../../src/dex-registry/src/registry/asset.rs"]
pub mod asset;

#[cfg(jemalloc)]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};

    struct Alloc;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    // Both interfaces use log2 alignment in the low flag bits.
    unsafe impl GlobalAlloc for Alloc {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32)
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            _rjem_sdallocx(ptr, layout.size(), layout.align().trailing_zeros() as i32)
        }
    }

    #[global_allocator]
    static A: Alloc = Alloc;
}
