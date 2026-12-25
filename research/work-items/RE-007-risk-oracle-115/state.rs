// SPDX-License-Identifier: MIT
// Owner prefixes and map shapes used by both producer functions.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
impl<K: Ord, V> L1Map<K, V> {
    fn get(&self, k: &K) -> Option<&V> {
        match self {
            Self::Small(d) => d
                .binary_search_by(|(key, _)| key.cmp(k))
                .ok()
                .and_then(|i| d.get(i))
                .map(|(_, v)| v),
            Self::Large(t) => t.get(k),
        }
    }
    #[inline]
    fn first(&self) -> Option<&V> {
        match self {
            Self::Small(d) => d.front().map(|(_, v)| v),
            Self::Large(t) => t.first_key_value().map(|(_, v)| v),
        }
    }
}
#[repr(C)]
pub struct Tier([u64; 3], u8);
#[repr(C)]
pub struct View<'a>(&'a str, &'a L1Map<u64, Tier>, u64);
#[repr(C)]
pub struct Asset([u64; 3], u32, u8, u8, [u8; 2]);
#[repr(C)]
pub struct Table(String, L1Map<u64, Tier>, u64);
#[repr(C)]
pub struct Meta {
    list: Vec<Asset>,
    rest: [u64; 3],
    tables: L1Map<u32, Table>,
    dex: usize,
}
impl Meta {
    fn asset(&self, k: usize) -> &Asset {
        let row = if k / 10000 == self.dex {
            self.list.get(k % 10000)
        } else {
            None
        };
        row.unwrap()
    }
}
#[repr(C)]
pub struct State {
    meta: Meta,
    gap: [u64; 19],
    amounts: L1Map<usize, i64>,
    other: [u64; 7],
    rows: Vec<[[u64; 4]; 3]>,
    gap2: [u64; 55],
    ordinary: L1Map<usize, f64>,
    special: L1Map<usize, f64>,
    gap3: [u64; 4],
    selector: L1Map<u64, u64>,
    tail: [u64; 38],
    skip: BTreeSet<usize>,
}
