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
struct Owner<T>(*mut T, usize, usize);
impl<T> Drop for Owner<T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { drop(Vec::from_raw_parts(self.0, self.1, self.2)) }
    }
}
enum Choice {
    A([usize; 3], Item<21>),
    B(Item<21>),
}
fn main() {
    retain_choice();
    std::hint::black_box(std::ptr::drop_in_place::<Owner<Item<21>>> as *const ());
}
fn retain_choice() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner<Choice>> as *const ());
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
