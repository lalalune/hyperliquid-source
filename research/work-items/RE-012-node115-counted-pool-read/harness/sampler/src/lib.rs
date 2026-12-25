//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::{
    hint::black_box,
    sync::atomic::{AtomicU64, Ordering},
};

/// Lock call site. #115 names the type `CodeLocation` in its lock diagnostics.
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}
/// Time at which a writer began to wait, in nanoseconds after the tracking origin; zero when none waits.
pub type Stamp = AtomicU64;
/// Read in this crate, so the load reaches the reader only after cross-crate inlining.
pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    black_box(divisor.get()) == 1
}
#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: CodeLocation, overlap: f64) {
    black_box((samples, &mut site, overlap));
}
/// Per-minute call counter of a lock (0x4770c90 in the node).
#[repr(C)]
pub struct Profile(pub [u64; 4]);
#[inline(never)]
pub fn finish(profile: &Profile, site: &CodeLocation, pair: (u64, u64), wait: f64, held: f64) {
    assert!(black_box(wait) >= 0.);
    black_box((profile, site, pair, held));
}
