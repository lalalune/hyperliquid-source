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
struct Dispatch([usize; 4], unsafe fn(*mut usize, usize, usize));
#[repr(C)]
struct Callback(*const Dispatch, usize, usize, [usize; 6]);
impl Drop for Callback {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { ((*self.0).1)(self.3.as_mut_ptr(), self.1, self.2) }
        }
    }
}
#[repr(C)]
struct Row(
    [usize; 6],
    Option<Item<7>>,
    std::mem::ManuallyDrop<Callback>,
);
impl Drop for Row {
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.2) }
    }
}
struct Owner(std::vec::IntoIter<Row>);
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
