// SPDX-License-Identifier: MIT
//! Static comparison probe. Opaque fields and helper signatures model the
//! accesses of this function only. Never link these declarations to the node.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};

#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Special {
    UsdtUsdcPx,
    NativePx,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum OracleKind {
    Spot,
    Mark,
    ExternalPerp,
}
#[derive(PartialOrd, Ord, PartialEq, Eq, Copy, Clone)]
pub enum Key {
    Special(Special),
    Perp(usize, OracleKind),
}

pub enum Map<K, V> {
    Small(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}
#[repr(C)]
pub struct Value {
    unknown: [u64; 6],
    pub price: u64,
}
pub type Prices = Map<Key, Value>;
#[inline]
pub fn lookup(prices: &Prices, which: Special) -> Option<&Value> {
    let copy = Key::Special(which);

    match prices {
        Map::Small(v) => v
            .binary_search_by(|(k, _)| k.cmp(&copy))
            .ok()
            .and_then(|i| v.get(i))
            .map(|x| &x.1),
        Map::Tree(m) => m.get(&copy),
    }
}
