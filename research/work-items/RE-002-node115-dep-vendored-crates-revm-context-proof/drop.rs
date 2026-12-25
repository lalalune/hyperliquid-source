//! Object-only probe. Allocation is deliberately unsupported.
use std::alloc::{GlobalAlloc, Layout};
#[repr(C)]
pub struct Item {
    keys: Vec<[u8; 32]>,
    address: [u8; 20],
}
#[no_mangle]
pub unsafe fn release(list: *mut Vec<Item>) {
    std::ptr::drop_in_place(list);
}
struct Probe;
extern "C" {
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for Probe {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        std::ptr::null_mut()
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        _rjem_sdallocx(ptr, layout.size(), 0)
    }
}
#[global_allocator]
static ALLOC: Probe = Probe;
