#![allow(dead_code)]
use std::collections::LinkedList;
enum Payload {
    Empty,
    Rows(LinkedList<Vec<[u8; 22]>>),
    Dynamic(Box<dyn Send>),
}
#[repr(C)]
struct Owner(Payload, usize, [usize; 2], usize, usize);
impl Drop for Owner {
    fn drop(&mut self) {
        if self.1 != 0 {
            self.3 = 8;
            self.4 = 0;
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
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
