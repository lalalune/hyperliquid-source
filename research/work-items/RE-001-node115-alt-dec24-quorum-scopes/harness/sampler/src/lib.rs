//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

/// Lock call site. #115 names the type `CodeLocation` in its lock diagnostics.
#[derive(Clone, Copy)]
pub struct CodeLocation {
    pub fln: &'static str,
    pub line: u32,
}

/// Where a lock is taken: a call site, or a name (its variant is the null file pointer).
#[derive(Clone, Copy)]
pub enum Site {
    Code(CodeLocation),
    Name(&'static str),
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
pub fn record(samples: &[u64; 30], mut site: Site, overlap: f64) {
    std::hint::black_box((samples, &mut site, overlap));
}

pub fn enabled() -> bool {
    matches!(MODE.tag, 14 | 15 | 19 | 20 | 21 | 22 | 32)
}

/// Owned value whose cleanup may unwind.
pub struct Owned<const N: usize>(pub [u64; N]);
impl<const N: usize> Drop for Owned<N> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(self.0[0]) != 3);
    }
}

/// Shared payloads. Their release is instantiated in this crate, so users call it through the GOT.
pub type Payload = std::sync::Arc<Owned<4>>;
pub type Block = std::sync::Arc<Owned<5>>;
#[inline(never)]
pub fn release(a: Payload, b: Block) {
    drop(a);
    drop(b);
}

/// 32-byte key, ordered by its bytes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hash(pub [u8; 32]);
