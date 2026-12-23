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
#[repr(C)]
struct Entry(
    [usize; 16],
    usize,
    [usize; 15],
    std::cell::UnsafeCell<Option<(&'static Table, usize)>>,
    AtomicUsize,
    [usize; 27],
    AtomicUsize,
);
#[repr(C)]
struct Table(usize, unsafe fn(usize));
extern "C-unwind" {
    fn flush(p: *mut usize);
}
#[inline(never)]
fn run(p: *mut usize) {
    unsafe { flush(p) }
}
struct Active(Handle);
impl Drop for Active {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let p = self.0 .0.as_ptr() as *mut Entry;
            if (*p).6.fetch_sub(1, Ordering::AcqRel) == 1 {
                run(&raw mut (*p).1);
                if (*p).4.fetch_or(2, Ordering::AcqRel) == 0 {
                    let cb = (*(*p).3.get()).take();
                    (*p).4.swap(0, Ordering::SeqCst);
                    if let Some((table, arg)) = cb {
                        (table.1)(arg)
                    }
                }
            }
        }
    }
}
#[repr(C)]
struct Head(usize, [u8; 24], Hold<Option<Active>>, usize);
impl Drop for Head {
    #[inline(always)]
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { Hold::drop(&mut self.2) }
        }
    }
}
extern "C-unwind" {
    fn pre(p: *mut usize);
}
struct Prefix(usize);
impl Drop for Prefix {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { pre(&mut self.0) }
    }
}
#[repr(C)]
struct Owner(Head, Hold<Prefix>);
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { Hold::drop(&mut self.1) }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
