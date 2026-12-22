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
token!(First, slow_a, "C-unwind");
extern "C-unwind" {
    fn a(p: *mut usize);
    fn b(p: *mut usize);
}
#[inline(never)]
fn third(p: &mut usize) {
    unsafe { a(p) }
}
#[inline(never)]
fn fourth(p: &mut usize) {
    unsafe { b(p) }
}
struct Clear<'a>(&'a mut u8);
impl Drop for Clear<'_> {
    fn drop(&mut self) {
        *self.0 = 0;
    }
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Owner([usize; 3], Hold<First>, u8, u8, u8, u8, usize);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        match self.3 {
            4 => {
                let _g = Clear(&mut self.5);
                fourth(&mut self.6)
            }
            3 => {
                let _g = Clear(&mut self.5);
                third(&mut self.6)
            }
            0 => unsafe { Hold::drop(&mut self.1) },
            _ => (),
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
