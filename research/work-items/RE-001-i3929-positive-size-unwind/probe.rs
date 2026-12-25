#![allow(dead_code)]
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
macro_rules! token {
    ($t:ident,$f:ident,$abi:literal) => {
        extern $abi {
            fn $f(p: *mut NonNull<AtomicUsize>);
        }
        #[repr(transparent)]
        struct $t(NonNull<AtomicUsize>);
        impl Drop for $t {
            #[inline(always)]
            fn drop(&mut self) {
                unsafe {
                    if self.0.as_ref().fetch_sub(1, Ordering::Release) == 1 {
                        fence(Ordering::Acquire);
                        $f(&mut self.0)
                    }
                }
            }
        }
    };
}

token!(Left, slow_left, "C-unwind");
token!(Right, slow_right, "C-unwind");
#[repr(u8)]
enum Choice {
    L(Left),
    R(Right),
}
#[repr(C)]
struct Last(isize, *mut u8, usize);
impl Drop for Last {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 > 0 {
            unsafe {
                std::alloc::dealloc(
                    self.1,
                    Layout::from_size_align_unchecked(self.0 as usize, 1),
                )
            }
        }
    }
}
#[repr(C, align(8))]
struct Owner([u8; 744]);
extern "C-unwind" {
    fn tail_impl(p: *mut u8);
}
#[inline(never)]
fn tail(p: *mut u8) {
    unsafe { tail_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => std::ptr::drop_in_place(p.add(64).cast::<Last>()),
                1 => std::ptr::drop_in_place(p.add(88).cast::<Vec<u8>>()),
                2 => *p.add(0x2d1) = 0,
                3 => tail(p.add(0x150)),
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

            if *p.add(0x2e1) == 3 {
                let _last = Guard::<0>(p);
                let _buf = Guard::<1>(p);
                if *p.add(0x2d8) == 3 && *p.add(0x2d2) == 3 {
                    let _flag = Guard::<2>(p);
                    let _tail = Guard::<3>(p);
                    std::ptr::drop_in_place(p.add(0x140).cast::<Choice>())
                }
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
