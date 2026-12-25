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

/// Sorted rows: a ring while small, a tree when large (the tag is the niche of the ring's capacity).
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
enum Iter<'a, K, V> {
    Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
    Tree(std::collections::btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(rows) => rows.next().map(|(key, value)| (key, value)),
            Self::Tree(rows) => rows.next(),
        }
    }
}
/// The extra wrapper keeps the match out of the callers' own inlining, as in RE-012-node115-agy-infoapi-profiled-reads-1.
struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<I::Item> {
        self.0.next()
    }
}
impl<K, V> Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Iter::Ring(rows.iter()),
            Self::Tree(rows) => Iter::Tree(rows.iter()),
        })
    }
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).ok().and_then(|at| rows.get(at)).map(|row| &row.1),
            Self::Tree(rows) => rows.get(key),
        }
    }
}

/// One vault: 0xb8 bytes. Only the fields that the collectors read are named.
#[repr(C)]
pub struct Vault {
    pub head: [u64; 4],
    /// +0x20
    pub name: String,
    pub body: [u64; 13],
    /// +0xa0
    pub leader: Address,
    /// +0xb4
    pub closed: bool,
}

/// What pricing a vault share needs besides the vault: clearinghouse, chain +0x80 and chain +0x670.
pub struct Pricing<'a, C, O, P> {
    pub clearinghouse: &'a C,
    pub option: &'a O,
    pub prices: &'a P,
}
impl Vault {
    /// Placeholder of the function behind GOT slot 0x64e5070: the user's equity in millionths, zero when there is none.
    #[inline(never)]
    pub fn equity(&self, mut user: Address, pricing: Pricing<'_, [u64; 162], [u64; 2], [u64; 3]>) -> u64 {
        black_box((self as *const Self, &mut user, pricing.clearinghouse as *const _));
        1
    }
    /// Placeholder of the function behind GOT slot 0x64e6e90: a time that belongs to the user's share.
    #[inline(never)]
    pub fn time(&self, mut user: Address) -> chrono::NaiveDateTime {
        black_box((self as *const Self, &mut user));
        chrono::NaiveDateTime::default()
    }
}
