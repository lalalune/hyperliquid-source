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
token!(Left, a, "C-unwind");
token!(Right, b, "C-unwind");
#[repr(u64)]
enum Choice {
    L(Left),
    R(Right),
}
struct Head([usize; 12]);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
impl Drop for Head {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Pair(Choice, Head);
#[repr(C)]
struct Rest(Vec<u8>, [usize; 6], (*mut u8, usize), usize);
impl Drop for Rest {
    fn drop(&mut self) {
        unsafe {
            if self.3 != 0 {
                sdallocx(self.2 .0, self.3.wrapping_mul(32), 0)
            }
        }
    }
}
#[repr(C)]
struct Row(Pair, Rest);
struct Owner(Option<Row>);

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
