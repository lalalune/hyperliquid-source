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
extern "C-unwind" {
    fn finish(p: usize);
    fn release_large(p: *mut usize);
    fn release_last(p: *mut usize);
}
#[inline(never)]
fn release(p: usize) {
    unsafe { finish(p) }
}
#[repr(C)]
struct Large([usize; 92]);
impl Drop for Large {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_large(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Last(usize);
impl Drop for Last {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_last(&mut self.0) }
    }
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Owner(
    [usize; 6],
    Hold<First>,
    usize,
    Hold<Large>,
    usize,
    Hold<Last>,
);
struct Guard<const N: usize>(*mut Owner);
impl<const N: usize> Drop for Guard<N> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match N {
                1 => Hold::drop(&mut (*self.0).1),
                3 => Hold::drop(&mut (*self.0).3),
                5 => Hold::drop(&mut (*self.0).5),
                _ => unreachable!(),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        let word = self.4;
        let p = self as *mut Self;
        let _a = Guard::<3>(p);
        let _b = Guard::<1>(p);
        let _c = Guard::<5>(p);
        release(word)
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
