//! Upstream crate: calls into it go through the GOT, as in #115.
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub enum Iter<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}
impl<'a, K, V> Iterator for Iter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Iter::Small(i) => i.next().map(|(k, v)| (k, v)),
            Iter::Large(i) => i.next(),
        }
    }
}
impl<K, V> L1Map<K, V> {
    #[inline]
    pub fn iter(&self) -> Iter<'_, K, V> {
        match self {
            L1Map::Small(q) => Iter::Small(q.iter()),
            L1Map::Large(m) => Iter::Large(m.iter()),
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Host {
    H0,
    H1,
    H2,
    H3,
    H4,
    H5,
    H6,
    H7,
    H8,
    H9,
    H10,
    H11,
    H12,
    H13,
    H14,
    H15,
    H16,
    H17,
    H18,
    H19,
    H20,
}
pub struct Config {
    pub w: [u64; 9],
    pub host: Host,
}
pub static CONFIG: LazyLock<Config> = LazyLock::new(|| Config {
    w: black_box([0; 9]),
    host: black_box(Host::H0),
});

pub type User = [u8; 20];
/// Address book of the validators: rows by address, and two user sets.
pub struct Book {
    pub rows: L1Map<Ipv4Addr, [u32; 5]>,
    pub a: BTreeSet<User>,
    pub b: BTreeSet<User>,
    pub counts: [u64; 3],
}
#[inline(never)]
pub fn book(kind: u8, state: &u64, user: &Option<User>) -> Book {
    black_box((kind, state, user));
    if black_box(false) {
        panic!()
    }
    Book {
        rows: L1Map::Small(VecDeque::new()),
        a: BTreeSet::new(),
        b: BTreeSet::new(),
        counts: black_box([0; 3]),
    }
}
#[derive(Clone, Copy)]
pub struct Now(pub u32, pub u32, pub u32);
#[inline(never)]
pub fn now() -> Now {
    black_box(Now(1, 2, 3))
}
pub struct Guard {
    pub w: u64,
}
impl Guard {
    #[inline(never)]
    pub fn guard(&self, now: &Now) -> bool {
        black_box((self, now));
        if black_box(false) {
            panic!()
        }
        black_box(false)
    }
}
/// Optional settings of an alert.
#[derive(Default)]
pub struct Alert {
    pub every: Option<[u64; 1]>,
    pub at: u32,
    pub x: bool,
    pub y: bool,
}
#[inline(never)]
#[track_caller]
pub fn alert(set: &Alert, text: std::fmt::Arguments<'_>) {
    black_box((set, &text, std::panic::Location::caller()));
    if black_box(false) {
        panic!()
    }
}

/// Bounded rendering of a message part.
pub struct Text<T>(pub T);
impl<T: std::fmt::Display> std::fmt::Display for Text<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        black_box(f);
        black_box(&self.0);
        Ok(())
    }
}
pub struct Limited<T>(pub T);
impl<T: std::fmt::Debug> std::fmt::Debug for Limited<T> {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        black_box(f);
        black_box(&self.0);
        Ok(())
    }
}
