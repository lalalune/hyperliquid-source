use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
extern "C-unwind" {
    fn slow(p: *mut NonNull<AtomicUsize>);
    fn first(x: usize);
    fn release(p: *mut usize);
}
#[repr(C)]
struct Tail([usize; 138]);
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release(self.0.as_mut_ptr()) }
    }
}
#[repr(transparent)]
struct Token(NonNull<AtomicUsize>);
impl Drop for Token {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            if self.0.as_ref().fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                slow(&mut self.0)
            }
        }
    }
}
#[inline(never)]
fn finish(x: usize) {
    unsafe { first(x) }
}
use std::mem::ManuallyDrop as Hold;
#[repr(C)]
struct Owner(Hold<Tail>, usize, Hold<Token>);
struct End<'a>(&'a mut Owner);
impl Drop for End<'_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { Hold::drop(&mut self.0 .0) }
    }
}
struct Count<'a, 'b>(&'a mut End<'b>);
impl Drop for Count<'_, '_> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { Hold::drop(&mut self.0 .0 .2) }
    }
}
impl Drop for Owner {
    #[inline(always)]
    fn drop(&mut self) {
        let mut end = End(self);
        let count = Count(&mut end);
        finish(count.0 .0 .1);
        drop(count);
        drop(end);
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Owner> as *const ());
}
