#![allow(dead_code)]
#[repr(C, align(8))]
struct Owner([u8; 152], Vec<u8>);
extern "C-unwind" {
    fn head_impl(p: *mut u8);
}
#[inline(never)]
fn head(p: *mut u8) {
    unsafe { head_impl(p) }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        head(self.0.as_mut_ptr());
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
