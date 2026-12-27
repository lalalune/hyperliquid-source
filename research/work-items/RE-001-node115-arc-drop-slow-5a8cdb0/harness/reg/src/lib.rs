#![forbid(unsafe_code)]
use std::num::NonZeroU64;

pub struct LockReg(pub NonZeroU64, pub [u64; 4]);

impl Drop for LockReg {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(self);
    }
}
