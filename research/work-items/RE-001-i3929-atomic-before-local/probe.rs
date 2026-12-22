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
token!(Handle, slow, "C-unwind");
extern "C-unwind" {
    fn local(p: *mut usize);
    fn open(p: *mut usize);
    fn close(p: *mut usize);
}
#[repr(transparent)]
struct Local(NonNull<usize>);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            let n = self.0.as_mut();
            *n = n.wrapping_sub(1);
            if *n == 0 {
                local(self as *mut _ as _)
            }
        }
    }
}
struct Open([usize; 46]);
impl Drop for Open {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { open(self.0.as_mut_ptr()) }
    }
}
struct Close([usize; 38]);
impl Drop for Close {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { close(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Buffer([usize; 3]);
impl Drop for Buffer {
    fn drop(&mut self) {
        let size = self.0[0];
        if size as isize > 0 {
            unsafe { sdallocx(self.0[1] as *mut u8, size, 0) }
        }
    }
}
#[repr(C)]
struct Pair(Buffer, std::mem::ManuallyDrop<Local>);
impl Drop for Pair {
    fn drop(&mut self) {
        unsafe { std::mem::ManuallyDrop::drop(&mut self.1) }
    }
}
#[repr(C)]
struct Owner([usize; 28], Open, Handle, [usize; 3], Close, Pair, Buffer);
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
