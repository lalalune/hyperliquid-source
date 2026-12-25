//! Call boundaries outside the reading crate. Bodies are placeholders; only types and linkage matter.
#![forbid(unsafe_code)]
use std::{
    collections::{BTreeMap, VecDeque},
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
/// Auction status, 0x38 bytes.
pub struct AuctionStatus {
    pub first: Option<u64>,
    pub rest: [u64; 5],
}
readers! {
    fn auction_status(auction: &Auction, tokens: &Tokens, time: &Time) -> AuctionStatus;
}

/// Sorted rows: a ring while small, a tree when large (the tag is the niche of the ring's capacity).
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
impl<K: Ord, V> Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(key))
                .ok()
                .and_then(|i| rows.get(i))
                .map(|(_, v)| v),
            Self::Tree(rows) => rows.get(key),
        }
    }
}

/// Error codes of an action. Only the size, the 16-byte alignment, the first tag past the last code and an owned release that is a
/// function of its own (node 0x29ec3c0) are modeled; the owning variants are placeholders.
#[repr(u16)]
#[derive(Debug)]
pub enum ActionError {
    Wide([u128; 6]) = 0,
    Text(String) = 2,
    Texts(Vec<String>) = 3,
    Pair(String, String) = 4,
    Rows(Vec<Vec<u64>>) = 5,
    Tree(BTreeMap<u64, String>) = 6,
    Shared(std::sync::Arc<String>) = 7,
    Maybe(Option<String>, Vec<u32>) = 8,
    Owned(Box<dyn std::any::Any>) = 0x3d,
    Unknown = 0x156,
    Last = 0x1a1,
}
/// Reply row of 0x110 bytes; its first word has the niche of a string.
pub struct Summary {
    pub name: String,
    pub owned: Box<dyn std::any::Any>,
    pub rest: [u64; 29],
}
#[inline(never)]
pub fn summary(dex: u64, row: &Row, context: &[u64; 61]) -> Option<Summary> {
    black_box((dex, row, context));
    assert!(black_box(true));
    black_box(None).unwrap()
}
/// Row of one registry, 0x510 bytes.
#[repr(C)]
pub struct Row {
    pub head: [u64; 10],
    /// +0x50
    pub context: usize,
    pub gap: [u64; 100],
    /// +0x378
    pub present: Option<Vec<u64>>,
    pub gap2: [u64; 34],
    /// +0x4a0
    pub id: u64,
    pub tail: [u64; 13],
}
