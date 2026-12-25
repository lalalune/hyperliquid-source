#![allow(dead_code)]
#[repr(C, align(8))]
struct Owner([u8; 1464]);
extern "C-unwind" {
    fn late_impl(p: *mut u8);
}
#[inline(never)]
fn late(p: *mut u8) {
    unsafe { late_impl(p) }
}
extern "C-unwind" {
    fn early_impl(p: *mut u8);
}
#[inline(never)]
fn early(p: *mut u8) {
    unsafe { early_impl(p) }
}
extern "C-unwind" {
    fn payload_impl(p: *mut u8);
}
#[inline(never)]
fn payload(p: *mut u8) {
    unsafe { payload_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => *p.add(0x5b1) = 0,
                1 => *p.add(0x79) = 0,
                2 => std::ptr::drop_in_place(p.add(0x90).cast::<Vec<u8>>()),
                _ => unreachable!(),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();

            match *p.add(0x5b2) {
                3 => {
                    let _flag = Guard::<0>(p);
                    late(p.add(0x2a0))
                }
                0 => {
                    if *p.add(0x279) == 3 {
                        match *p.add(0x78) {
                            3 => early(p.add(0x80)),
                            5 => {
                                let _flag = Guard::<1>(p);
                                let _vec = Guard::<2>(p);
                                payload(p.add(0xb8))
                            }
                            _ => (),
                        }
                    }
                }
                _ => (),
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
