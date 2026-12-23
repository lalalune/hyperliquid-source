//! Stand-in for the one-in-N sampler, node 0x1562120 (rand::random::<usize>() % divisor.get() == 0).
use std::num::NonZeroUsize;

#[inline(never)]
pub fn one_in(divisor: NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}
