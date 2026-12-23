#![allow(dead_code)]
extern "C-unwind" {
    fn one(p: *mut u8);
    fn two(p: *mut u8);
}
#[repr(C)]
struct First([usize; 3]);
impl Drop for First {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { one(self.0.as_mut_ptr().cast()) }
    }
}
struct Next(std::mem::ManuallyDrop<Vec<u8>>, [usize; 48]);
impl Drop for Next {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { two(self as *mut _ as *mut u8) }
    }
}
#[repr(C)]
struct Row(First, std::mem::ManuallyDrop<Option<Next>>);
impl Drop for Row {
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.1) }
    }
}
#[repr(C)]
struct Owner(*mut Row, usize, usize);
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe { drop(Vec::from_raw_parts(self.0, self.1, self.2)) }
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
