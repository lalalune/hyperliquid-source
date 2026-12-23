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

#[repr(C, align(8))]
struct Owner(Pair, [u8; 3672]);
#[repr(C)]
struct Pair(Choice, Tail);
extern "C-unwind" {
    fn shared_impl(p: *mut u8);
}
#[inline(never)]
fn shared(p: *mut u8) {
    unsafe { shared_impl(p) }
}
extern "C-unwind" {
    fn leaf_impl(p: *mut u8);
}
#[inline(never)]
fn leaf(p: *mut u8) {
    unsafe { leaf_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => *p.add(0xe29) = 0,
                _ => unreachable!(),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self as *mut Owner as *mut u8;
            if *p.add(0xe50) == 3 && *p.add(0xe40) == 3 && *p.add(0xe38) == 3 {
                match *p.add(0xe30) {
                    3 => match *p.add(0xe2a) {
                        0 => shared(p.add(0x558)),
                        3 => {
                            let _flag = Guard::<0>(p);
                            leaf(p.add(0x990))
                        }
                        _ => (),
                    },
                    0 => shared(p.add(0xf8)),
                    _ => (),
                }
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
