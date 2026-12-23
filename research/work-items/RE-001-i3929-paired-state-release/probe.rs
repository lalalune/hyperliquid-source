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
token!(Second, slow_b, "C");
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Pair(First, Second);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
#[repr(C)]
struct Pending([usize; 52]);
impl Drop for Pending {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(self.0.as_mut_ptr()) }
    }
}
#[repr(C)]
struct Owner(usize, Hold<Pair>, [usize; 13], Hold<Pending>, u8);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            match self.4 {
                3 => Hold::drop(&mut self.3),
                0 => Hold::drop(&mut self.1),
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
