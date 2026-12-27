//! Types of other crates: the ring-or-tree map, the token rows and amounts. Bodies marked "stand-in" are not node code.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Sorted rows: a ring while small, a tree when large.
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
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(rows) => rows.size_hint(),
            Self::Tree(rows) => rows.size_hint(),
        }
    }
}
/// The wrapper keeps the match out of the callers' own inlining.
struct Rows<I>(I);
impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;
    fn next(&mut self) -> Option<I::Item> {
        self.0.next()
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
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
    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).ok().and_then(|at| rows.get(at)).map(|row| &row.1),
            Self::Tree(rows) => rows.get(key),
        }
    }
}
impl Map<u64, u64> {
    /// The amount of a token, 0 without an entry.
    pub fn wei(&self, token: u64) -> Wei {
        Wei(self.get(&token).copied().unwrap_or(0))
    }
}

const fn powers() -> [f64; 256] {
    let mut out = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        out[i] = out[i - 1] * 10.0;
        i += 1;
    }
    out
}
static POWERS_OF_TEN: [f64; 256] = powers();

/// One token: 0x158 bytes. Only the field that the collector reads is named.
#[repr(C)]
pub struct Token {
    pub before: [u8; 0x49],
    pub wei_decimals: u8,
    pub after: [u8; 0x158 - 0x4a],
}
#[repr(C)]
pub struct SpotMeta {
    pub before: [u64; 3],
    pub token_infos: Vec<Token>,
    pub between: [u64; 3],
    pub classes: [u64; 4],
}

/// The stand-ins may unwind, as the functions they stand for do.
fn may_unwind() {
    if black_box(false) {
        panic!()
    }
}
/// Stand-in for 0x3c07600, the class of a token. The collector drops the result.
#[inline(never)]
pub fn class_of(classes: &[u64; 4], token: u64) -> u8 {
    may_unwind();
    black_box(classes);
    black_box(token) as u8
}
/// Stand-in for 0x4524e40, which reports an overflow.
#[inline(never)]
pub fn overflow_event(kind: u8, at: &'static std::panic::Location<'static>) {
    may_unwind();
    black_box((kind, at));
}

impl SpotMeta {
    pub fn to_f64(&self, token: u64, wei: u64) -> f64 {
        wei as f64 / POWERS_OF_TEN[self.token_infos.get(token as usize).unwrap().wei_decimals as usize]
    }
    pub fn human(&self, token: u64, wei: u64) -> f64 {
        class_of(&self.classes, token);
        self.to_f64(token, wei)
    }
}
#[repr(C)]
pub struct Exchange {
    pub before: [u64; 18],
    /// +0x90
    pub spot: SpotMeta,
}

pub type Address = [u8; 20];

#[derive(Clone, Copy)]
pub struct Wei(pub u64);
impl std::ops::Add for Wei {
    type Output = Wei;
    /// Saturating, with a report.
    #[track_caller]
    fn add(self, other: Wei) -> Wei {
        match self.0.checked_add(other.0) {
            Some(sum) => Wei(sum),
            None => {
                overflow_event(0, std::panic::Location::caller());
                Wei(self.0.saturating_add(other.0))
            }
        }
    }
}
/// The two amounts of 0x2c622f0. Only the second is used here.
#[derive(Clone, Copy)]
pub struct Pair {
    pub first: Wei,
    pub second: Wei,
}
impl Pair {
    pub fn second(&self) -> Wei {
        self.second
    }
}
