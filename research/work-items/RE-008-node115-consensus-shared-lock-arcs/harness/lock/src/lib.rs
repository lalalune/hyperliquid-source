//! Upstream crate: the registration of a named lock. The node drops it through the GOT.
use std::hint::black_box;
use std::num::NonZeroU64;

/// Five words with a one-value niche.
pub struct Registered(pub NonZeroU64, pub [u64; 4]);
impl Drop for Registered {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
        assert!(!black_box(false));
    }
}
pub fn keep() -> usize {
    black_box(std::ptr::drop_in_place::<Registered> as *const () as usize)
}
