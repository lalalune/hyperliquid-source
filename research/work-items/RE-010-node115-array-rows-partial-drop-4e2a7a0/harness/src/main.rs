//! Unconsumed rows of a two-row array: each has a word and a map from 20-byte keys to vectors of 16-byte rows.
#![allow(dead_code)]
#![forbid(unsafe_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

#[global_allocator]
static ALLOC: jem::Jem = jem::Jem;

/// Sorted ring when small, tree when large.
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);
pub type Rows = Vec<[u64; 2]>;
pub type Map = L1Map<User, Rows>;

impl<K, V> L1Map<K, V> {
    fn len(&self) -> usize { match self { Self::Small(r) => r.len(), Self::Large(t) => t.len() } }
}
#[inline(never)]
fn visit(asset: u64, map: &Map) -> bool { black_box((asset, map)); black_box(map.len() > 3) }

/// Other users keep the drop of one row and of the tree iterator out of line.
#[inline(never)]
pub fn row(r: (u64, Map)) -> u64 { black_box(&r); r.0 }
#[inline(never)]
pub fn row2(r: (u64, Map)) -> bool { visit(r.0, &r.1) }
#[inline(never)]
pub fn sort(m: Map) -> Vec<(User, Rows)> { match m { L1Map::Small(r) => r.into_iter().collect(), L1Map::Large(t) => t.into_iter().collect() } }

#[inline(never)]
fn entry(user: &User, rows: &Rows) -> bool { if black_box(false) { panic!("row"); } black_box((user, rows)); black_box(rows.len() > 3) }
/// Works through two maps by value; a refusal in the middle drops the rest.
#[inline(never)]
pub fn settle<const SPOT: bool>(a: u64, x: Map, b: u64, y: Map, out: &mut Vec<u64>) -> Result<u64, u64> {
    let mut n = SPOT as u64;
    for (asset, map) in [(a, x), (b, y)] {
        if visit(asset, &map) { return Err(asset); }
        out.push(asset);
        match map {
            L1Map::Small(r) => for (user, rows) in r { if entry(&user, &rows) { return Err(n); } n += rows.len() as u64; },
            L1Map::Large(t) => for (user, rows) in t { if entry(&user, &rows) { return Err(n); } n += rows.len() as u64; },
        }
    }
    Ok(n)
}
fn main() {
    black_box((settle::<true> as fn(_, _, _, _, _) -> _, settle::<false> as fn(_, _, _, _, _) -> _));
    black_box((row as fn(_) -> _, row2 as fn(_) -> _));
    black_box((sort as fn(_) -> _));
}
