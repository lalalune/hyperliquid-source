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
token!(First, slow, "C-unwind");
struct Fields(First, (String, usize));
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Owner(u8, usize, Hold<Fields>);
extern "C-unwind" {
    fn finish(p: usize);
    fn fallback(p: *mut u8);
}
#[inline(never)]
fn release(p: usize) {
    unsafe { finish(p) }
}
#[inline(never)]
fn other(p: &mut Owner) {
    unsafe { fallback(&mut p.0) }
}
struct Guard<'a>(&'a mut Owner);
#[inline(never)]
fn landing(f: &mut Hold<Fields>) {
    unsafe { Hold::drop(f) }
}
impl Drop for Guard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        landing(&mut self.0 .2)
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 == 68 {
            let g = Guard(self);
            release(g.0 .1);
            std::mem::forget(g);
            unsafe { Hold::drop(&mut self.2) }
        } else {
            other(self)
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
