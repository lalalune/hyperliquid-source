#![allow(dead_code)]
#[repr(C)]
struct Item<const N: usize>([usize; N]);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
impl<const N: usize> Drop for Item<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Span(*mut ([usize; 2], Item<3>), usize, usize);
impl Drop for Span {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.0, self.2)) }
    }
}
enum Tail {
    Empty,
    Rows(Span),
    Dynamic(Box<dyn Send>),
}
#[repr(C)]
struct Owner<const N: usize>([usize; N], Tail);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner<0>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<8>> as *const ());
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
