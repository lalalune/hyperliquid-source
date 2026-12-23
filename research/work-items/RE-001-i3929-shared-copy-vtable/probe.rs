#![allow(dead_code)]
trait Object {
    fn first(&self);
    fn copy(&self) -> Box<dyn Object>;
}
struct Row([u8; 17]);
impl Object for Row {
    fn first(&self) {}
    #[inline(never)]
    fn copy(&self) -> Box<dyn Object> {
        Box::new(Self(self.0))
    }
}
fn main() {
    std::hint::black_box(<Row as Object>::copy as *const ());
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
