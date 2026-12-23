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
struct Returned(Option<Active>, u32, u32);
#[allow(dead_code)]
struct Pair {
    small: u32,
    wide: usize,
}
extern "Rust" {
    fn get(a: usize, b: usize, t: &Pair) -> Returned;
}
#[inline(never)]
fn query(a: usize, b: usize, t: &Pair) -> Returned {
    unsafe { get(a, b, t) }
}
fn discard(a: usize, b: usize, c: u32, d: usize) {
    drop(query(a, b, &Pair { small: c, wide: d }))
}
fn main() {
    std::hint::black_box(discard as *const ());
}
