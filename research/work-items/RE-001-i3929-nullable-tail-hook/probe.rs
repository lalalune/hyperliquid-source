#![allow(dead_code)]
#[repr(C)]
struct Tree([usize; 3]);
extern "C-unwind" {
    fn tree(p: *mut usize);
}
impl Drop for Tree {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { tree(self.0.as_mut_ptr()) }
    }
}
enum Map {
    Tree(Tree),
    Ring(std::collections::VecDeque<[u64; 2]>),
}
#[repr(C)]
struct Target(*const unsafe extern "C-unwind" fn(*mut Target));
struct Handle(*mut Target);
impl Drop for Handle {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if !self.0.is_null() {
                (*(*self.0).0)(self.0)
            }
        }
    }
}
#[repr(C)]
struct Owner(Vec<u8>, Map, [u64; 4], Handle);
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
