// Compile-only layout witness. No allocator symbols are linked or executed.
use std::sync::Arc;

#[no_mangle]
pub fn release(table: Arc<[u64; 256]>) {
    drop(table)
}

#[cfg(sized_free)]
mod heap {
    use std::alloc::{GlobalAlloc, Layout};

    struct Heap;
    extern "C" {
        fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
        fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    fn flags(layout: Layout) -> i32 {
        if layout.align() <= 16 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        }
    }

    unsafe impl GlobalAlloc for Heap {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            _rjem_mallocx(layout.size(), flags(layout))
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            _rjem_sdallocx(ptr, layout.size(), flags(layout))
        }
    }

    #[global_allocator]
    static HEAP: Heap = Heap;
}
