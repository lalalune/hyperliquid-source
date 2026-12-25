#![forbid(unsafe_code)]
//! External call models. Sampling, reporting and the slot lookup have no side effects in this probe.
use alloy_primitives::{Address, U256};
use std::sync::{LazyLock, atomic::{AtomicU64, Ordering}};
use std::time::Instant;
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}
#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| {
    std::hint::black_box(Mode {
        opaque: [0; 9],
        tag: 0,
    })
});
#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: [u64; 3], overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}
pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}


pub enum DbError { Empty(u64), Missing(u64), Other(anyhow::Error), Backend(String), Decode(String) }

#[repr(C)]
pub struct State { pub opaque: [u64; 4] }
#[inline(never)]
pub fn storage(state: &State, address: &Address, slot: &U256) -> Result<U256, std::convert::Infallible> {
    std::hint::black_box((state, address, slot));
    Ok(std::hint::black_box(U256::from_limbs(state.opaque)))
}

#[repr(C)]
pub struct Tracking {
    pub samples: [u64; 30],
    pub writer: AtomicU64,
    pub origin: Instant,
}
/// Not generic and without an inline attribute: ThinLTO imports both functions into the callers.
pub fn nanos(t: &Tracking) -> u64 {
    t.origin.elapsed().as_nanos().try_into().unwrap_or(u64::MAX)
}
pub fn overlap_of(t: &Tracking, enter: u64) -> Option<f64> {
    let writer = t.writer.load(Ordering::Relaxed);
    if writer != 0 { Some(nanos(t).saturating_sub(enter.max(writer)) as f64 / 1e9) } else { None }
}
