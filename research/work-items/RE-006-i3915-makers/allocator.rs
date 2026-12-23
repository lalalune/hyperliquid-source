// SPDX-License-Identifier: MIT
// Adapted from RE-006-i3915-twap-user-cancel/user.rs.
use std::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jem;
#[global_allocator]
static ALLOC: Jem = Jem;
// Same alignment policy as RE-006-node115-orderbook-fde-rebuild.
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() {
        0
    } else {
        l.align().trailing_zeros() as i32
    }
}
// SAFETY: static archive only. Requires the matching prefixed jemalloc
// ABI at final link. Tests use the platform allocator instead.
unsafe impl GlobalAlloc for Jem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if flags(layout) == 0 {
            unsafe { _rjem_malloc(layout.size()) }
        } else {
            unsafe { _rjem_mallocx(layout.size(), flags(layout)) }
        }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        unsafe {
            _rjem_sdallocx(p, layout.size(), flags(layout));
        }
    }
}
