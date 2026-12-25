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

#[repr(C, align(8))]
struct Owner([u8; 5288]);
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
extern "C-unwind" {
    fn tail_impl(p: *mut u8);
}
#[inline(never)]
fn tail(p: *mut u8) {
    unsafe { tail_impl(p) }
}
struct Guard<const I: u8>(*mut u8);
impl<const I: u8> Drop for Guard<I> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0;
            match I {
                0 => tail(p.add(40)),
                1 => std::ptr::drop_in_place(p.add(32).cast::<Handle>()),
                2 => *p.add(0x1491) = 0,
                _ => unreachable!(),
            }
        }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0.as_mut_ptr();

            match *p.add(0x14a0) {
                3 => {
                    let _last = Guard::<0>(p);
                    let _count = Guard::<1>(p);
                    match *p.add(0x1498) {
                        3 => match *p.add(0x1492) {
                            0 => shared(p.add(0xa20)),
                            3 => {
                                let _flag = Guard::<2>(p);
                                leaf(p.add(0xf20))
                            }
                            _ => (),
                        },
                        0 => shared(p.add(0x538)),
                        _ => (),
                    }
                }
                0 => {
                    let _last = Guard::<0>(p);
                    let _count = Guard::<1>(p);
                    shared(p.add(72))
                }
                _ => (),
            }
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
