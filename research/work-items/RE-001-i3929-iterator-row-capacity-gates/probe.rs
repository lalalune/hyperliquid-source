#![allow(dead_code)]
#[repr(C, align(8))]
struct Row<const W: bool, const S: bool>([u8; 648]);
#[inline(always)]
unsafe fn free<const S: bool>(p: *mut u8) {
    if S {
        let n = p.cast::<usize>().read();
        if n as isize > 0 {
            sdallocx(p.add(8).cast::<*mut u8>().read(), n.wrapping_mul(32), 0)
        }
    } else {
        std::ptr::drop_in_place(p.cast::<Option<Vec<[usize; 4]>>>())
    }
}
impl<const W: bool, const S: bool> Drop for Row<W, S> {
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();
            let a = if W { 56 } else { 48 };
            let b = if W { 352 } else { 336 };
            free::<S>(p.add(a + 136));
            if *p.add(a).cast::<u32>() != 2 {
                free::<S>(p.add(a + 40))
            }
            free::<S>(p.add(b + 136));
            if *p.add(b).cast::<u32>() != 2 {
                free::<S>(p.add(b + 40))
            }
        }
    }
}
struct Owner<const W: bool, const S: bool>(std::vec::IntoIter<Row<W, S>>);
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner<false, false>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<false, true>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Owner<true, false>> as *const ());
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
