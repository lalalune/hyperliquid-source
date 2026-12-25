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
    fn cleanup(p: *mut usize);
}
#[inline(never)]
fn visit(p: &mut usize) {
    unsafe { cleanup(p) }
}
use std::mem::ManuallyDrop;
struct Guard<'a>(&'a mut ManuallyDrop<Handle>);
impl Drop for Guard<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(self.0) }
    }
}
#[repr(C)]
struct Owner(usize, ManuallyDrop<Handle>, usize);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        let _guard = Guard(&mut self.1);
        visit(&mut self.2)
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
