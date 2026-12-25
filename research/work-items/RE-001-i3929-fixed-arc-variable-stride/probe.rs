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
struct Buffer<const N: usize>(Vec<[usize; N]>, usize);
impl<const N: usize> Drop for Buffer<N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self as *mut _ as _) }
    }
}
enum Payload<const N: usize> {
    Rows(Buffer<N>),
    Other(Item<3>),
}
#[repr(C)]
struct Shared<const N: usize>(usize, Payload<N>);
use std::sync::Arc;
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Arc<Shared<22>>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Arc<Shared<77>>> as *const ());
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
