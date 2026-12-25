//! Cross-crate call boundaries for `RE-012-i3927-node-runtime-profiled-locks-wave2`.
#![forbid(unsafe_code)]

use std::num::NonZeroUsize;
use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

/// Lock call site (`CodeLocation` in node #115 lock diagnostics).
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// Time at which a writer began to wait, in nanoseconds after the tracking origin; zero when none waits.
pub type Stamp = AtomicU64;

/// Read across crate boundary so the relaxed load reaches the reader after cross-crate inlining.
pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}

#[inline(never)]
pub fn sample_one_in(divisor: NonZeroUsize) -> bool {
    let n = std::hint::black_box(divisor.get());
    assert!(n != 999);
    n == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}

pub static MODE: LazyLock<Mode> =
    LazyLock::new(|| std::hint::black_box(Mode { opaque: [0; 9], tag: 0 }));

pub type Samples = [u64; 29];

#[inline(never)]
pub fn record(samples: &parking_lot::Mutex<Samples>, mut site: CodeLocation, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}
