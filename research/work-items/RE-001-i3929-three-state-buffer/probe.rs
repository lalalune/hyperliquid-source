use std::mem::ManuallyDrop as Hold;
extern "C-unwind" {
    fn inner(p: *mut usize);
    fn finish(p: usize);
}
#[inline(never)]
fn run(p: &mut usize) {
    unsafe { inner(p) }
}
#[inline(never)]
fn release(p: usize) {
    unsafe { finish(p) }
}
#[repr(C)]
struct Owner(
    [usize; 18],
    usize,
    Hold<Vec<u32>>,
    [usize; 8],
    usize,
    [usize; 464],
    u8,
    [u8; 7],
    u8,
    [u8; 8],
    u8,
    u8,
);
struct Guard<const I: u8>(*mut Owner);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match I {
                0 => (*self.0).10 = 0,
                1 => release((*self.0).1),
                _ => Hold::drop(&mut (*self.0).2),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.11 == 3 {
            let p = self as *mut Self;
            let _clear = Guard::<0>(p);
            let _tail = Guard::<1>(p);
            let _items = Guard::<2>(p);
            if self.8 == 3 && self.6 == 3 {
                run(&mut self.4)
            }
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
