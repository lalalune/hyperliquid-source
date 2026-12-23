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
struct Hook(*const unsafe extern "C-unwind" fn(*mut Hook));
struct Exit(Option<std::ptr::NonNull<Hook>>);
impl Drop for Exit {
    fn drop(&mut self) {
        unsafe {
            if let Some(h) = self.0 {
                (*h.as_ref().0)(h.as_ptr())
            }
        }
    }
}
enum Choice {
    List(Vec<[usize; 2]>, [usize; 5]),
    Other(Item<7>),
}
#[repr(C)]
struct Part([usize; 5]);
extern "C-unwind" {
    fn finalize(p: *mut usize);
}
impl Drop for Part {
    fn drop(&mut self) {
        unsafe { finalize(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Inner(Choice, Exit);
#[repr(C)]
struct Shared(usize, Vec<u8>, Inner, [usize; 2], Part, Item<85>);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<std::sync::Arc<Shared>> as *const ());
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
