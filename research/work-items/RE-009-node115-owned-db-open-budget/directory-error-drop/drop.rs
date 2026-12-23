// Compile-only allocator ABI probe. No native allocator linked or invoked.
use std::alloc::{GlobalAlloc, Layout};
struct SizedRelease;
extern "C" {
    fn mallocx(n: usize, flags: i32) -> *mut u8;
    fn sdallocx(p: *mut u8, n: usize, flags: i32);
}
fn flags(l: Layout) -> i32 {
    let a = l.align();
    if a > 16 || a > l.size() {
        a.trailing_zeros() as i32
    } else {
        0
    }
}
unsafe impl GlobalAlloc for SizedRelease {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        mallocx(l.size(), flags(l))
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        sdallocx(p, l.size(), flags(l))
    }
}
#[global_allocator]
static A: SizedRelease = SizedRelease;

/// Safety: p must point to a live, exclusively owned error, consumed once.
#[no_mangle]
pub unsafe fn release(p: *mut std::io::Error) {
    std::ptr::drop_in_place(p)
}
