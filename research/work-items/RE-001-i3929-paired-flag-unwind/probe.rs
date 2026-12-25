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
use std::mem::ManuallyDrop as Hold;
extern "C-unwind" {
    fn run(p: *mut usize);
}
#[inline(never)]
fn cleanup(p: &mut [usize; 448]) {
    unsafe { run(p.as_mut_ptr()) }
}
#[repr(C)]
struct Owner([usize; 448], Hold<Handle>, Hold<Handle>, u8, u8, u8);
struct Guard<const I: u8>(*mut Owner);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match I {
                0 => (*self.0).3 = 0,
                1 => Hold::drop(&mut (*self.0).1),
                _ => (*self.0).4 = 0,
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.5 {
                3 => {
                    let p = self as *mut Self;
                    let _a = Guard::<2>(p);
                    let _b = Guard::<1>(p);
                    let _c = Guard::<0>(p);
                    cleanup(&mut (*p).0)
                }
                0 => Hold::drop(&mut self.2),
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
