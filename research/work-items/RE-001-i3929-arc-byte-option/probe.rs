use std::hint::black_box;
use std::sync::Arc;
#[repr(C)]
struct Tail([usize; 3]);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Shared<T>(T, Tail);
fn main() {
    black_box(std::ptr::drop_in_place::<Arc<Shared<Vec<u8>>>> as *const ());
    black_box(std::ptr::drop_in_place::<Arc<Shared<Option<Vec<u8>>>>> as *const ());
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
