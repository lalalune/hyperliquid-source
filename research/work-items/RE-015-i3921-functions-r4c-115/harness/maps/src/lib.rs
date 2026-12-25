//! Types that live in another crate than the row collectors: the ring-or-tree map, a vault, and token amounts.
#![forbid(unsafe_code)]
use chrono::NaiveDateTime;
use std::collections::{BTreeMap, VecDeque};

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
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Ring(rows) => rows.size_hint(),
            Self::Tree(rows) => rows.size_hint(),
        }
    }
}
/// The extra wrapper keeps the match out of the callers' own inlining.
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

/// Milliseconds since the epoch; times before it count as zero.
pub fn millis(t: &NaiveDateTime) -> u64 {
    t.and_utc().timestamp_millis().max(0) as u64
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

#[repr(C)]
pub struct Token {
    pub before: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub after: [u64; 33],
}

#[repr(C)]
pub struct SpotMeta {
    pub before: [u64; 3],
    pub token_infos: Vec<Token>,
}

#[derive(Clone, Copy)]
pub struct TokenIndex(pub usize);
impl TokenIndex {
    pub fn from_wei(self, meta: &SpotMeta, wei: u64) -> f64 {
        wei as f64 / POWERS_OF_TEN[meta.token_infos.get(self.0).unwrap().wei_decimals as usize]
    }
}
