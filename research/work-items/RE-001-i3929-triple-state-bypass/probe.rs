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
token!(Second, slow_b, "C-unwind");
token!(Third, slow_c, "C-unwind");
#[repr(C)]
struct Triple(First, Second, Third);
#[repr(C)]
struct Owner(std::mem::ManuallyDrop<Triple>, u8);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        if self.1 != 4 {
            unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
