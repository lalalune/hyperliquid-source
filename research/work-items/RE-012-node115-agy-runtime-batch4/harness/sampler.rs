//! Call boundary stand-in crate for counted lock snapshot reader 0x4fc3490. MIT.
#![forbid(unsafe_code)]
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}
pub type Stamp = AtomicU64;
pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    std::hint::black_box(divisor.get()) == 1
}
pub type Samples = [u64; 29];
#[inline(never)]
pub fn record(samples: &parking_lot::Mutex<Samples>, mut site: CodeLocation, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}
#[repr(C)]
pub struct Profile(pub [u64; 4]);
#[inline(never)]
pub fn finish(profile: &Profile, site: &CodeLocation, pair: (u64, u64), wait: f64, held: f64) {
    assert!(std::hint::black_box(wait) >= 0.0);
    std::hint::black_box((profile, site, pair, held));
}
