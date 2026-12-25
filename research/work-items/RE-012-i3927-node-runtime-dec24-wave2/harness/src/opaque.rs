//! Stand-ins for values whose own drop glue is a separate #115 function.
use std::hint::black_box;
use std::mem::ManuallyDrop;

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
impl<const ID: usize, const N: usize> std::future::Future for Opq<ID, N> {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if black_box(false) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    }
}
pub fn opq<const ID: usize, const N: usize>() -> Opq<ID, N> {
    black_box(Opq([0; N]))
}

/// N + 3 words with a capacity niche. rustc places fields with the largest niche first.
pub struct Nq<const ID: usize, const N: usize>(ManuallyDrop<String>, [u64; N]);
impl<const ID: usize, const N: usize> Drop for Nq<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { sink(ID, self as *mut Self as *mut u8) }
    }
}
pub fn nq<const ID: usize, const N: usize>() -> Nq<ID, N> {
    black_box(Nq(ManuallyDrop::new(String::new()), [0; N]))
}

/// A call that can unwind; it gives values moved around it a drop flag.
#[inline(never)]
pub fn may_panic() {
    if black_box(false) { panic!() }
}

pub fn pin<T>() -> usize {
    black_box(std::ptr::drop_in_place::<T> as *const () as usize)
}
pub fn glue1<A, F>(_: fn(A) -> F) -> usize { pin::<F>() }
pub fn glue2<A, B, F>(_: fn(A, B) -> F) -> usize { pin::<F>() }
pub fn glue3<A, B, C, F>(_: fn(A, B, C) -> F) -> usize { pin::<F>() }
pub fn glue5<A, B, C, D, E, F>(_: fn(A, B, C, D, E) -> F) -> usize { pin::<F>() }
