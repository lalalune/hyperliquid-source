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

token!(Left, slow_left, "C-unwind");
token!(Right, slow_right, "C-unwind");
#[repr(u8)]
enum Choice {
    L(Left),
    R(Right),
}
struct Tail(usize);
extern "C-unwind" {
    fn finish(p: *mut usize);
}
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { finish(&mut self.0) }
    }
}

#[repr(C)]
struct Pair(Choice, Tail);
#[repr(C, align(8))]
struct Owner([u8; 200]);
impl Drop for Owner {
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();
            match *p.add(41) {
                3 if *p.add(168) == 3 => std::ptr::drop_in_place(p.add(56).cast::<Pair>()),
                4 if *p.add(192) == 3 && *p.add(184) == 3 => {
                    std::ptr::drop_in_place(p.add(72).cast::<Pair>())
                }
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
