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
#[repr(C)]
struct Pair(Vec<u32>, Item<4>);
#[repr(C)]
struct Deferred(*mut Exit);
impl Drop for Deferred {
    fn drop(&mut self) {
        unsafe { std::ptr::drop_in_place(self.0) }
    }
}
#[repr(C)]
struct Shared([usize; 20]);
impl Drop for Shared {
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();
            if *p.cast::<u8>() != 0 {
                std::ptr::drop_in_place(p.add(3).cast::<Pair>())
            } else {
                let _exit = Deferred(p.add(17).cast::<Exit>());
                std::ptr::drop_in_place(p.add(11).cast::<Vec<u8>>());
                std::ptr::drop_in_place(p.add(4).cast::<Pair>());
            }
        }
    }
}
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
