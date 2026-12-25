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

/// Refusal of an action or query: 0x70 bytes, 16-byte alignment, tags 0..=0x1a1 in a leading u16.
/// Its cleanup lives outside the reading crate and may unwind.
#[repr(u16)]
pub enum ActionError {
    Payload([u128; 6]) = 0,
    Named(String) = 1,
    Pair(String, String) = 2,
    Names(Vec<String>) = 3,
    Boxed(Box<[u64; 4]>, String) = 4,
    Three(String, String, String) = 5,
    Listed(String, Vec<String>) = 6,
    Tree(Box<Vec<String>>) = 7,
    Io(std::io::Error) = 8,
    UnknownOutcome = 0xfc,
    LiveOutcome = 0xfe,
    NoAnnotationStore = 0x156,
    CoinTooLong(std::mem::MaybeUninit<[u64; 2]>, usize) = 0x158,
    Last = 0x1a1,
}
impl Drop for ActionError {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(&*self) as *const Self as usize != 3);
    }
}
impl std::fmt::Debug for ActionError {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if std::hint::black_box(self as *const Self as usize) == 1 { "a" } else { "b" })
    }
}

/// Two forms of the node map: a sorted ring up to 64 entries, else a B-tree.
pub enum L1Map<K, V> {
    Large(std::collections::BTreeMap<K, V>),
    Small(std::collections::VecDeque<(K, V)>),
}
enum L1MapIterInner<'a, K, V> {
    Large(std::collections::btree_map::Iter<'a, K, V>),
    Small(std::collections::vec_deque::Iter<'a, (K, V)>),
}
pub struct L1MapIter<'a, K, V>(L1MapIterInner<'a, K, V>);
impl<'a, K, V> Iterator for L1MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            L1MapIterInner::Large(it) => it.next(),
            L1MapIterInner::Small(it) => it.next().map(|(k, v)| (k, v)),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            L1MapIterInner::Large(it) => it.size_hint(),
            L1MapIterInner::Small(it) => it.size_hint(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        L1MapIter(match self {
            L1Map::Small(d) => L1MapIterInner::Small(d.iter()),
            L1Map::Large(m) => L1MapIterInner::Large(m.iter()),
        })
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Large(m) => m.get(key),
            L1Map::Small(d) => match d.binary_search_by(|(k, _)| k.cmp(key)) {
                Ok(i) => d.get(i).map(|(_, v)| v),
                Err(_) => None,
            },
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn contains_key(&self, key: &K) -> bool {
        match self {
            L1Map::Large(m) => m.contains_key(key),
            L1Map::Small(d) => d.binary_search_by(|(k, _)| k.cmp(key)).is_ok(),
        }
    }
}
/// perpAnnotation reply, 0x60 bytes; released in the order of 0x29f4cd0: words 0, 3, 9 and 6.
pub struct Annotation {
    pub first: String,
    pub second: String,
    pub third: Option<String>,
    pub list: Vec<String>,
}
impl Clone for Annotation {
    #[inline(never)]
    fn clone(&self) -> Self {
        std::hint::black_box(self);
        std::hint::black_box(None).unwrap()
    }
}
/// Stored annotation, 0x70 bytes: the reply and the time it was set.
#[repr(C)]
pub struct StoredAnnotation {
    pub annotation: Annotation,
    pub time: [u64; 2],
}
/// Annotation store of one perp DEX, 0x200 bytes, map by asset at +0x1e0.
#[repr(C)]
pub struct AnnotationRow {
    pub head: [u64; 60],
    pub by_asset: L1Map<u64, StoredAnnotation>,
}
impl<K: Ord, V> FromIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let mut vec: Vec<(K, V)> = iter.into_iter().collect();
        vec.sort_by(|(a, _), (b, _)| a.cmp(b));
        vec.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if vec.len() > 64 {
            Self::Large(vec.into_iter().collect())
        } else {
            let mut d = std::collections::VecDeque::from(vec);
            d.shrink_to_fit();
            Self::Small(d)
        }
    }
}
/// Open-interest caps by asset, the map at +0x30.
#[repr(C)]
pub struct Caps {
    pub head: [u64; 6],
    pub map: L1Map<u32, u64>,
}
/// Limits of one perp DEX; the leading string gives Option its niche. Offsets from 0x297b8c0.
#[repr(C)]
pub struct Limits {
    pub name: String,
    pub mid: [u64; 29],
    pub total_oi_cap: u64,
    pub oi_sz_cap_per_perp: u64,
    pub max_transfer_ntl: u64,
    pub pad: [u64; 2],
    pub caps: Box<Caps>,
}
#[repr(C)]
pub struct PerpDex {
    pub head: [u64; 0x6f],
    pub limits: Option<Limits>,
}
impl PerpDex {
    #[inline(never)]
    pub fn coin(&self, asset: u32) -> String {
        std::hint::black_box((self, asset));
        String::new()
    }
}
/// Perp asset of a coin name on its DEX.
#[inline(never)]
pub fn parse_perp(coin: &str, dex: &PerpDex) -> Result<u64, ActionError> {
    std::hint::black_box((coin, dex));
    std::hint::black_box(None).unwrap()
}
pub struct Dexes(pub [u64; 4]);
impl Dexes {
    #[inline(never)]
    pub fn get_by_name(&self, name: &str) -> Result<&PerpDex, ActionError> {
        std::hint::black_box((self, name));
        std::hint::black_box(None).unwrap()
    }
    #[inline(never)]
    pub fn perp_dex(&self, name: &str) -> Result<&PerpDex, ActionError> {
        std::hint::black_box((self, name));
        std::hint::black_box(None).unwrap()
    }
}

/// Refusal of a coin name of more than 100 bytes: releases the name and keeps its length. It has a drop and no inline hint,
/// so the reading crate gets it only at link time, after its result was placed in the reply.
pub fn coin_too_long(coin: String) -> ActionError {
    let length = coin.len();
    drop(coin);
    ActionError::CoinTooLong(std::mem::MaybeUninit::uninit(), length)
}

/// Perp asset of a coin name, with the DEX named before the first colon.
#[inline(always)]
pub fn perp_asset(dexes: &user::Dexes, coin: &str) -> Result<u64, ActionError> {
    let dex = user::get_by_name(dexes, match coin.split_once(':') {
        Some((d, _)) => d,
        None => "",
    })?;
    user::parse_perp(coin, dex)
}
pub mod outcome;
pub mod user;
