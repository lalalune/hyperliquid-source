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
#[repr(C)]
struct Allocation(
    AtomicUsize,
    AtomicUsize,
    Option<Box<dyn Send>>,
    Option<Handle>,
);
extern "C-unwind" {
    fn finish(p: *mut u8);
}
#[inline(never)]
fn notify(p: *mut u8) {
    unsafe { finish(p) }
}
struct Weak(NonNull<Allocation>);
impl Drop for Weak {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0.as_ptr() as usize != usize::MAX
                && (*self.0.as_ptr()).1.fetch_sub(1, Ordering::Release) == 1
            {
                fence(Ordering::Acquire);
                std::alloc::dealloc(
                    self.0.as_ptr().cast(),
                    std::alloc::Layout::new::<Allocation>(),
                )
            }
        }
    }
}
struct Owner(NonNull<Allocation>);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let _weak = Weak(self.0);
            let a = self.0.as_ptr();
            struct OnExit<T>(*mut T);
            impl<T> Drop for OnExit<T> {
                fn drop(&mut self) {
                    unsafe { std::ptr::drop_in_place(self.0) }
                }
            }
            let _d = OnExit(std::ptr::addr_of_mut!((*a).2));
            struct Release(*mut Allocation);
            impl Drop for Release {
                fn drop(&mut self) {
                    unsafe { std::ptr::drop_in_place(std::ptr::addr_of_mut!((*self.0).3)) }
                }
            }
            let _h = Release(a);
            notify(std::ptr::addr_of_mut!((*a).2).cast());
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
