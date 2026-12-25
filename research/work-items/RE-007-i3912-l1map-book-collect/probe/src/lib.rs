//! L1Map built from a parallel iterator, as #115 does at 0x3c6dc40: collect, stable sort by key,
//! keep the last value of each key, then a ring (at most 64 entries) or a B-tree.
//! The value type is a stand-in of the observed size (32 bytes); only the 20-byte key is read.
//! RE-007-i3912-l1map-book-collect adds `collect_books` (MIT, independently written): a parallel map of
//! 8-byte items (references to a 16-byte key: u64 and a one-byte enum) into 40-byte (key, BTreeMap) rows
//! collected into an L1Map, the shape of node 115 0x3ec1350 / 0x37131a0. The closure body, `Book` and the
//! value map are stand-ins; they only have to keep the closure shim out of line (it is not compared).
//! `count_for` (also added here) counts 0xa0-byte rows whose Option<[u8; 20]> at +0x78 equals a captured key,
//! the shape of node 115 0x3ebdf70; `Row` and the map stage are stand-ins of the observed layout and consumer.
use rayon::prelude::*;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord + Send, V: Send> FromParallelIterator<(K, V)> for L1Map<K, V> {
    #[inline(never)]
    fn from_par_iter<I: IntoParallelIterator<Item = (K, V)>>(par_iter: I) -> Self {
        let mut v: Vec<(K, V)> = par_iter.into_par_iter().collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v.dedup_by(|a, b| {
            if a.0 == b.0 {
                std::mem::swap(a, b);
                true
            } else {
                false
            }
        });
        if v.len() > 64 {
            L1Map::Large(v.into_iter().collect())
        } else {
            let mut d = VecDeque::from(v);
            d.shrink_to_fit();
            L1Map::Small(d)
        }
    }
}

pub type Address = [u8; 20];
pub type Value = [u64; 4];

#[inline(never)]
pub fn collect(src: &[(Address, u64)], k: &u64) -> L1Map<Address, Value> {
    src.par_iter().map(|(a, b)| (*a, [*b, *k, 0, 1])).collect()
}

#[inline(never)]
pub fn collect_set(src: &[(Address, u64)]) -> L1Map<Address, ()> {
    src.par_iter().map(|(a, _)| (*a, ())).collect()
}

#[inline(never)]
pub fn collect_pair(src: &[(Address, u64)], k: &u64) -> L1Map<Address, [u64; 2]> {
    src.par_iter().map(|(a, b)| (*a, [*b, *k])).collect()
}

#[inline(never)]
pub fn collect_rows(src: &[(Address, u64)], k: &u64) -> L1Map<Address, Vec<[u64; 6]>> {
    src.par_iter().map(|(a, b)| (*a, vec![[*b; 6]; *k as usize])).collect()
}

pub type Key = (u64, bool);

pub struct Book {
    pub ids: Vec<u64>,
    pub levels: BTreeMap<u64, u64>,
    pub live: bool,
}

#[inline(never)]
pub fn collect_books(keys: &[&Key], book: &Book, skip: &[u64]) -> L1Map<Key, BTreeMap<u64, u64>> {
    keys.par_iter()
        .map(|k| {
            let (a, b) = **k;
            let m: BTreeMap<u64, u64> = if book.live {
                let inner: L1Map<u64, u64> =
                    book.ids.par_iter().filter(|x| (**x & 1 == 1) == b && !skip.contains(x)).map(|x| (*x ^ a, *x)).collect();
                match inner {
                    L1Map::Small(d) => d.into_iter().collect(),
                    L1Map::Large(m) => m,
                }
            } else {
                book.levels.iter().filter(|(p, _)| (**p & 1 == 1) == b).map(|(p, q)| (*p ^ a, *q)).collect()
            };
            let mut m = m;
            if m.len() > book.ids.len() {
                let cut = m.keys().nth(book.ids.len()).copied().unwrap_or(a);
                let rest = m.split_off(&cut);
                for (p, q) in rest {
                    *m.entry(p & a).or_insert(0) += q;
                }
            }
            (**k, m)
        })
        .collect()
}

#[repr(C)]
pub struct Row {
    pub head: [u64; 15],
    pub who: Option<Address>,
    pub tail: [u64; 2],
}

const _: () = assert!(std::mem::size_of::<Row>() == 0xa0);

#[inline(never)]
pub fn count_for(rows: &[Row], user: &Address) -> usize {
    rows.par_iter().map(|r| &r.who).filter(|w| **w == Some(*user)).count()
}
