//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::{
    hint::black_box,
    sync::{
        LazyLock,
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

macro_rules! readers {
    ($(fn $name:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(#[inline(never)]
        pub fn $name($($a: $t),*) -> $r {
            black_box(($($a,)*));
            assert!(black_box(true));
            black_box(None).unwrap()
        })*
    };
}

/// Seconds, nanoseconds and day of a chain time.
pub type Time = [u32; 3];
pub struct Tokens(pub [u64; 188]);
/// Gas auction of one kind of deployment; the tag 2 of its first word marks an absent auction.
pub struct Auction {
    pub start: Option<Option<[u32; 15]>>,
}
/// Auction status, 0x40 bytes with a niche in the first word.
pub struct AuctionStatus {
    pub first: Option<u64>,
    pub rest: [u64; 5],
}
readers! {
    fn auction_status(auction: &Auction, tokens: &Tokens, time: &Time) -> AuctionStatus;
}
