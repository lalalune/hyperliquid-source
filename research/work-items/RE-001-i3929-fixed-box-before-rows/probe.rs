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
#[repr(transparent)]
struct Buffer(Vec<[usize; 64]>);
extern "C-unwind" {
    fn release(p: *mut u8);
}
impl Drop for Buffer {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release((self as *mut Self).cast()) }
    }
}
#[repr(C)]
struct Tail([usize; 2], Buffer);
#[repr(C)]
struct Owner(Item<124>, Box<[usize; 320]>, [usize; 3], Tail);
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
