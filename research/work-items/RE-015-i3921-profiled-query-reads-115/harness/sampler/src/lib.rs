//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::{
    hint::black_box,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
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
    std::hint::black_box(divisor.get()) == 1
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
pub static MODE: LazyLock<Mode> = LazyLock::new(|| std::hint::black_box(Mode { opaque: [0; 9], tag: 0 }));

#[inline(never)]
pub fn record(samples: &[u64; 30], mut site: CodeLocation, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

pub type Address = [u8; 20];

/// Shared tables behind one counted 0x60-byte allocation. Row sizes follow the release at 0x2ee4040; row contents are stand-ins.
pub struct Tables {
    pub first: Vec<Row<14>>,
    pub second: Vec<Row<8>>,
    pub third: Vec<Row<4>>,
}
/// Two strings and N plain words.
pub struct Row<const N: usize> {
    pub names: (String, String),
    pub rest: [u64; N],
}

/// Another owner of the tables: the release of the last reference is instantiated here, not in the reading crate.
#[inline(never)]
pub fn release(tables: Arc<Tables>) {
    drop(black_box(tables));
}
