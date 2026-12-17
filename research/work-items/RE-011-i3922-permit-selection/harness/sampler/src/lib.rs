#![forbid(unsafe_code)]
//! Cross-crate call boundaries for the timed selection wrapper.
//! The selector models the no-refresh case. The draw has no RNG.
use std::sync::Arc;

#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}

pub struct Semaphore(pub [u64; 5]);

#[repr(C)]
pub struct Pool {
    pub semaphore: Arc<Semaphore>,
    pub count: usize,
}

#[repr(C)]
pub struct Limiter {
    pub tracker: [u64; 13],
    pub pools: [Pool; 2],
}

#[inline(never)]
pub fn select(state: &mut Limiter, alternate: bool) -> (Arc<Semaphore>, f64) {
    std::hint::black_box(&mut *state);
    let index = usize::from(alternate);
    (
        state.pools[index].semaphore.clone(),
        f64::from_bits(state.tracker[4 + 2 * index]),
    )
}

pub fn release(permit: Arc<Semaphore>) {
    drop(permit)
}
