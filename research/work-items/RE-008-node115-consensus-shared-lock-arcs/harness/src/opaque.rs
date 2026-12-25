//! Stand-ins for values whose own drop glue is a separate function of the node.
use std::hint::black_box;

/// N words without a niche; the drop is an out-of-line call that may unwind.
#[repr(C)]
pub struct Opaque<const ID: usize, const N: usize>(pub [u64; N]);
impl<const ID: usize, const N: usize> Drop for Opaque<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((ID, &mut self.0));
        assert!(!black_box(false));
    }
}

/// N + 1 words with a one-value niche.
pub struct OpaqueNiche<const ID: usize, const N: usize>(std::num::NonZeroU64, [u64; N]);
impl<const ID: usize, const N: usize> Drop for OpaqueNiche<ID, N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box((ID, &mut self.0));
        assert!(!black_box(false));
    }
}
