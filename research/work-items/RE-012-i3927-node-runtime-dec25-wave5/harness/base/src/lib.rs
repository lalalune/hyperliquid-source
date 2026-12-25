//! Call boundaries of the lock and the tracker. Bodies are placeholders; types and linkage matter.
use std::hint::black_box;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

/// Lock call site. #115 names the type `CodeLocation` in its lock diagnostics.
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// Time at which a writer began to wait, in nanoseconds after the origin; zero when none waits.
pub type Stamp = AtomicU64;
pub fn writer(stamp: &Stamp) -> u64 {
    stamp.load(Ordering::Relaxed)
}

/// Stand-in for 0x1562120.
#[inline(never)]
pub fn sample_one_in(divisor: std::num::NonZeroUsize) -> bool {
    black_box(divisor.get()) == 1
}

pub type Samples = [u64; 29];
/// Stand-in for 0x4771f70.
#[inline(never)]
pub fn record(samples: &parking_lot::Mutex<Samples>, mut site: CodeLocation, overlap: f64) {
    black_box((samples, &mut site, overlap));
}

#[repr(C)]
pub struct Mode {
    pub opaque: [u64; 9],
    pub tag: u8,
}
/// Stand-in for the lazy value at 0x64f06c0.
pub static MODE: LazyLock<Mode> = LazyLock::new(|| black_box(Mode { opaque: [0; 9], tag: 0 }));
#[inline]
pub fn reports_slow_locks() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

#[repr(C)]
pub struct Fields(pub Option<&'static str>, pub u8, pub u8, pub u8, pub u8, pub u8, pub u8);
/// Stand-in for the message writer 0x150b310.
#[inline(never)]
#[track_caller]
pub fn report(fields: Fields, msg: std::fmt::Arguments<'_>) {
    let at = std::panic::Location::caller();
    assert!(black_box((&fields, &msg, at)).0.1 != 0xff);
}
