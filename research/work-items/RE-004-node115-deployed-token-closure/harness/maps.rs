//! Types that live in another crate than the collector: the ring-or-tree map, the token table and the state rows.
//! Fields named `a` to `f` are not read by the collector.
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map, vec_deque};
use std::hint::black_box;

pub type Address = [u8; 20];

/// Sorted rows: a ring while small, a tree when large (the tag is the niche of the ring's capacity).
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
enum Iter<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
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
    /// The same lookup without the inline hint, for a caller that keeps it out of line until the ThinLTO link.
    pub fn get_far(&self, key: &K) -> Option<&V> {
        match self {
            Self::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).ok().and_then(|at| rows.get(at)).map(|row| &row.1),
            Self::Tree(rows) => rows.get(key),
        }
    }
    #[inline]
    pub fn has(&self, key: &K) -> bool {
        match self {
            Self::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).is_ok(),
            Self::Tree(rows) => rows.contains_key(key),
        }
    }
    pub fn has_far(&self, key: &K) -> bool {
        match self {
            Self::Ring(rows) => rows.binary_search_by(|row| row.0.cmp(key)).is_ok(),
            Self::Tree(rows) => rows.contains_key(key),
        }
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

#[repr(C)]
pub struct Token {
    pub a: [u64; 9],
    pub sz_decimals: u8,
    pub wei_decimals: u8,
    pub b: [u8; 6],
    pub spots: Vec<u64>,
    pub full_name: Option<String>,
    pub c: [u64; 19],
    pub fee: u64,
    pub d: [u8; 0x22],
    pub deployer: Option<Address>,
    pub e: u8,
}
#[repr(C)]
pub struct SpotMeta {
    pub a: [u64; 3],
    pub tokens: Vec<Token>,
}
/// First balances of a token: per address, per other token, and the addresses that are left out.
#[repr(C)]
pub struct Genesis {
    pub users: Map<Address, u64>,
    pub tokens: Map<u64, u64>,
    pub excluded: BTreeSet<Address>,
}
#[repr(C)]
pub struct Gas {
    pub a: [u64; 4],
}
#[repr(C)]
pub struct State {
    pub a: [u64; 16],
    pub gas: Gas,
    pub b: [u64; 154],
    pub genesis: Map<u64, Genesis>,
    pub seeded: Map<u64, u64>,
}

/// Lets the stand-ins unwind as far as the compiler can see. It never does.
fn may_unwind() {
    if black_box(false) {
        panic!()
    }
}
/// Stand-in for the display name of a token.
#[inline(never)]
pub fn token_name(token: u64, meta: &SpotMeta) -> String {
    may_unwind();
    black_box(meta as *const SpotMeta);
    format!("token {token}")
}
impl Gas {
    /// Stand-in for the lookup of the gas price of a deployment.
    #[inline(never)]
    pub fn of(&self, token: u64) -> Option<u64> {
        may_unwind();
        black_box(self as *const Gas);
        black_box(Some(token))
    }
}
impl SpotMeta {
    pub fn token(&self, token: u64) -> &Token {
        self.tokens.get(token as usize).unwrap()
    }
    pub fn to_f64(&self, token: u64, wei: u64) -> f64 {
        wei as f64 / POWERS_OF_TEN[self.token(token).wei_decimals as usize]
    }
    pub fn name(&self, token: u64) -> String {
        token_name(token, self)
    }
}
pub fn amount(token: u64, wei: u64, meta: &SpotMeta) -> f64 {
    wei as f64 / POWERS_OF_TEN[meta.token(token).wei_decimals as usize]
}
pub type Hidden = Map<u64, [u64; 4]>;
pub mod hidden {
    pub fn has(hidden: &super::Hidden, spot: u64) -> bool {
        hidden.has_far(&spot)
    }
}
