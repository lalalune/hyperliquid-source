// MIT. Compile-only allocator ABI witness. No allocator is linked.
use std::alloc::{GlobalAlloc, Layout};
struct Heap;
extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        std::hint::assert_unchecked(l.size() != 0);
        let f = flags(l);
        if f == 0 {
            _rjem_malloc(l.size())
        } else {
            _rjem_mallocx(l.size(), f)
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, l: Layout) {
        std::hint::assert_unchecked(l.size() != 0 && !ptr.is_null());
        _rjem_sdallocx(ptr, l.size(), flags(l))
    }
}
#[global_allocator]
static HEAP: Heap = Heap;
