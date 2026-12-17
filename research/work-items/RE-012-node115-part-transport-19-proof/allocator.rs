use core::alloc::{GlobalAlloc, Layout};
unsafe extern "C" {
    fn mallocx(size: usize, flags: i32) -> *mut u8;
    fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
struct Alloc;
unsafe impl GlobalAlloc for Alloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        unsafe { mallocx(l.size(), l.align().trailing_zeros() as i32) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { sdallocx(p, l.size(), l.align().trailing_zeros() as i32) }
    }
}
#[global_allocator]
static A: Alloc = Alloc;
