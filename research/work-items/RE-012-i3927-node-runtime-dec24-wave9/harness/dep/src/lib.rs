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

use std::sync::atomic::AtomicUsize;
use std::cell::UnsafeCell;
use std::task::Waker;
/// Shape of the tokio mpsc channel block, as far as the release of a sender touches it.
#[repr(C)]
pub struct Chan { pub a: [u64; 14], pub tx: UnsafeCell<[u64; 16]>, pub waker: UnsafeCell<Option<Waker>>, pub state: AtomicUsize, pub b: [u64; 22], pub senders: AtomicUsize, pub tail: Payload }
unsafe impl Sync for Chan {}
unsafe impl Send for Chan {}
pub fn chan() -> usize {
    let c = black_box(Arc::new(Chan { a: [0; 14], tx: UnsafeCell::new([0; 16]), waker: UnsafeCell::new(None), state: AtomicUsize::new(0), b: [0; 22], senders: AtomicUsize::new(1), tail: Payload([0; 1]) }));
    let n = c.a.len();
    drop(c);
    n
}
