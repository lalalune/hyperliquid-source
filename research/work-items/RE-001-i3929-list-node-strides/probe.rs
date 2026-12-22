#![allow(dead_code)]
use std::collections::LinkedList;
enum Payload<const M: usize> {
    Empty,
    Rows(LinkedList<Vec<[u8; M]>>),
    Dynamic(Box<dyn Send>),
}
#[repr(C)]
struct Owner<const N: usize, const M: usize>([usize; N], Payload<M>);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner<8, 2064>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<0, 2064>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<4, 22>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<0, 22>> as *const ());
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
