#[repr(C)]
struct Tail([usize; 7]);
extern "C-unwind" {
    fn release_tail(p: *mut usize);
}
impl Drop for Tail {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { release_tail(self.0.as_mut_ptr()) }
    }
}
use std::ptr::NonNull;
use std::sync::atomic::{fence, AtomicUsize, Ordering};
extern "C-unwind" {
    fn slow(p: *mut NonNull<AtomicUsize>);
}
#[repr(C)]
struct Owner<const N: usize>(
    [usize; N],
    std::mem::ManuallyDrop<Tail>,
    NonNull<AtomicUsize>,
    usize,
);
impl<const N: usize> Drop for Owner<N> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let guard = Guard(&mut self.1);
            if self.2.as_ref().fetch_sub(1, Ordering::Release) == 1 {
                fence(Ordering::Acquire);
                slow(&mut self.2)
            }
            drop(guard);
        }
    }
}
fn main() {
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Owner<4>>> as *const ());
    std::hint::black_box(std::ptr::drop_in_place::<Vec<Owner<6>>> as *const ());
}
use std::mem::ManuallyDrop;
struct Guard<'a, T>(&'a mut ManuallyDrop<T>);
impl<T> Drop for Guard<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe { ManuallyDrop::drop(self.0) }
    }
}
