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
    Last = 0x1a1,
}
impl Drop for ActionError {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(std::hint::black_box(&*self) as *const Self as usize != 3);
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
    #[inline]
    pub fn iter(&self) -> L1MapIter<'_, K, V> {
        L1MapIter(match self {
            L1Map::Large(m) => L1MapIterInner::Large(m.iter()),
            L1Map::Small(d) => L1MapIterInner::Small(d.iter()),
        })
    }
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
pub struct Dexes(pub [u64; 4]);
impl Dexes {
    #[inline(never)]
    pub fn perp_dex(&self, name: &str) -> Result<&PerpDex, ActionError> {
        std::hint::black_box((self, name));
        std::hint::black_box(None).unwrap()
    }
}
