#![allow(dead_code)]
enum Inner {
    A(std::mem::ManuallyDrop<String>),
    B(std::mem::ManuallyDrop<String>),
    C,
}
impl Drop for Inner {
    #[inline(always)]
    fn drop(&mut self) {
        if !matches!(self, Self::C) {
            let s = match self {
                Self::A(s) | Self::B(s) => s,
                Self::C => unreachable!(),
            };
            unsafe { std::mem::ManuallyDrop::drop(s) }
        }
    }
}
enum Tail {
    Empty,
    Text(Inner),
    Dynamic(Box<dyn Send>),
}
#[repr(C)]
struct Owner(usize, usize, [usize; 9], u8, Tail);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.3 != 2 {
            self.0 = 8;
            self.1 = 0;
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
