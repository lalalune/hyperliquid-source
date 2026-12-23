#[repr(C)]
struct Owner(
    std::mem::ManuallyDrop<Vec<u8>>,
    Vec<Vec<u8>>,
    std::mem::ManuallyDrop<Option<Vec<u8>>>,
);
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.0);
            std::mem::ManuallyDrop::drop(&mut self.2)
        }
    }
}
unsafe fn build(p: *mut Owner) {
    std::ptr::drop_in_place(p)
}
fn main() {
    std::hint::black_box(build as *const ());
}
use std::alloc::{GlobalAlloc, Layout};
extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn sdallocx(p: *mut u8, size: usize, flags: i32);
}
struct Jemalloc;
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        malloc(l.size())
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::hint::assert_unchecked(!p.is_null() && l.size() != 0);
        sdallocx(
            p,
            l.size(),
            if l.align() <= 16 && l.align() <= l.size() {
                0
            } else {
                l.align().trailing_zeros() as i32
            },
        )
    }
}
#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;
