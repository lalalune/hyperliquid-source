#![allow(dead_code)]
extern "C-unwind" {
    fn finish(p: *mut u8);
}
#[inline(never)]
fn run(p: *mut u8) {
    unsafe { finish(p) }
}
struct Item(*mut u8);
impl Drop for Item {
    fn drop(&mut self) {
        run(self.0)
    }
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
union Data {
    direct: Hold<Item>,
    dynamic: Hold<Option<Box<dyn Send>>>,
}
#[repr(C)]
struct Inner(usize, Data);
impl Drop for Inner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0 == 0 {
                Hold::drop(&mut self.1.direct)
            } else {
                Hold::drop(&mut self.1.dynamic)
            }
        }
    }
}
#[repr(u8)]
enum Owner {
    Live(Inner),
    Empty,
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
