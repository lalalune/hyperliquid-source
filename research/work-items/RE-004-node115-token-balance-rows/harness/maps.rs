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

/// One token: 0x158 bytes. Only the field that the collectors read is named.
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
/// Stand-in for 0x3c07600, which classifies a token. The collector drops the result.
#[inline(never)]
pub fn class_token(classes: &[u64; 4], token: u64) -> u8 {
    may_unwind();
    black_box(classes);
    black_box(token) as u8
}
/// Stand-in for 0x421b2e0, which gives the name of a token.
#[inline(never)]
pub fn token_name(token: u64, meta: &SpotMeta) -> String {
    may_unwind();
    black_box(meta as *const SpotMeta);
    format!("token {token}")
}

impl SpotMeta {
    pub fn to_f64(&self, token: u64, wei: u64) -> f64 {
        wei as f64 / POWERS_OF_TEN[self.token_infos.get(token as usize).unwrap().wei_decimals as usize]
    }
    pub fn amount(&self, token: u64, wei: u64) -> f64 {
        class_token(&self.classes, token);
        self.to_f64(token, wei)
    }
    pub fn name(&self, token: u64) -> String {
        token_name(token, self)
    }
}
