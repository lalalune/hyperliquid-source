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
struct Tail(usize);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(&mut self.0) }
    }
}

#[repr(C, align(8))]
struct Owner(Pair, [u8; 752]);
#[repr(C)]
struct Pair(Choice, Tail);
extern "C-unwind" {
    fn shared_impl(p: *mut u8);
}
#[inline(never)]
fn shared(p: *mut u8) {
    unsafe { shared_impl(p) }
}
extern "C-unwind" {
    fn leaf_impl(p: *mut u8);
}
#[inline(never)]
fn leaf(p: *mut u8) {
    unsafe { leaf_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => *p.add(0xe9) = 0,
                1 => std::ptr::drop_in_place(p.add(0x100).cast::<Vec<u8>>()),
                _ => unreachable!(),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self as *mut Owner as *mut u8;
            if *p.add(0x2e9) == 3 {
                match *p.add(0xe8) {
                    3 => shared(p.add(0xf0)),
                    5 => {
                        let _flag = Guard::<0>(p);
                        let _vec = Guard::<1>(p);
                        leaf(p.add(0x128))
                    }
                    _ => (),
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
