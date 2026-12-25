//! Types of an upstream crate: their drop code is instantiated here and called through the GOT, as in #115.
use std::hint::black_box;
use std::num::NonZeroU64;
use std::sync::Arc;

pub struct Payload(pub [u64; 1]);
impl Drop for Payload {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(false) { panic!() }
    }
}
pub fn exercise(b: bool) {
    let a = black_box(Arc::new(Payload([1])));
    if b { drop(a.clone()); }
    drop(a);
}

/// Five words with a one-value niche.
pub struct Lock(pub NonZeroU64, pub [u64; 4]);
impl Drop for Lock {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        if black_box(false) { panic!() }
    }
}
pub fn lock_glue() -> usize { black_box(std::ptr::drop_in_place::<Lock> as *const () as usize) }
