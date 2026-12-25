//! Cross-crate lock telemetry boundaries for Node #115 profiled RwLock reads.
#![forbid(unsafe_code)]
use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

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

pub type User = [u8; 20];
