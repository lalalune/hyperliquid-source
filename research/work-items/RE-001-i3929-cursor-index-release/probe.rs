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
struct Item(Handle, usize);
#[repr(C)]
struct Cursor(std::ptr::NonNull<Item>, usize, usize);
extern "Rust" {
    fn get(p: usize) -> Option<Cursor>;
    fn first(p: *mut Item);
}
#[inline(never)]
fn next(p: usize) -> Option<Cursor> {
    unsafe { get(p) }
}
#[inline(never)]
fn release(p: &mut Item) {
    unsafe { first(p) }
}
impl Drop for Item {
    fn drop(&mut self) {
        release(self)
    }
}
fn drain(p: usize) {
    while let Some(Cursor(base, _, idx)) = next(p) {
        unsafe { std::ptr::drop_in_place(base.as_ptr().add(idx)) }
    }
}
fn main() {
    std::hint::black_box(drain as *const ());
}
