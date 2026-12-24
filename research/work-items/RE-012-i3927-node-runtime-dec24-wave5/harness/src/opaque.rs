//! Opaque leaves.
use std::hint::black_box;

extern "Rust" {
    fn sink(id: usize, p: *mut u8);
}

/// N words without a niche; the drop is an out-of-line call that may unwind.
#[repr(C)]
pub struct Opq<const ID: usize, const N: usize>(pub [u64; N]);
impl<const ID: usize, const N: usize> Drop for Opq<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(ID, self as *mut Self as *mut u8) }
    }
}

/// N + 1 words with a one-value niche.
pub struct Opz<const ID: usize, const N: usize>(std::num::NonZeroU64, [u64; N]);
impl<const ID: usize, const N: usize> Drop for Opz<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(ID, self as *mut Self as *mut u8) }
    }
}

/// A call that can unwind; it keeps the landing pads of its callers.
#[inline(never)]
pub fn may_panic() {
    if black_box(false) { panic!() }
}

/// N + 3 words with a wide niche.
pub struct Nq<const ID: usize, const N: usize>(std::mem::ManuallyDrop<String>, [u64; N]);
impl<const ID: usize, const N: usize> Drop for Nq<ID, N> {
    #[inline(never)]
    fn drop(&mut self) { unsafe { sink(ID, self as *mut Self as *mut u8) } }
}
pub fn pin<T>() -> usize {
    black_box(std::ptr::drop_in_place::<T> as *const () as usize)
}
