// SPDX-License-Identifier: MIT
//! Layout witnesses for two #115 functions. The field names are inferred.
//! The key, table and price views refine RE-007-risk-oracle-margin-deviation.
use std::collections::{BTreeMap, VecDeque};
use std::mem::MaybeUninit;
use std::num::NonZeroU32;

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

impl<K: Ord, V> Map<K, V> {
    pub fn lookup(&self, key: K) -> Option<&V> {
        match self {
            Map::Small(rows) => rows
                .binary_search_by(|(k, _)| k.cmp(&key))
                .ok()
                .and_then(|i| rows.get(i))
                .map(|x| &x.1),
            Map::Tree(tree) => tree.get(&key),
        }
    }
}

#[repr(C)]
pub struct Tier {
    pub unknown: [u64; 3],
    pub leverage: u8,
    pub tail: [u8; 7],
}
pub type Table = Map<u64, Tier>;

#[repr(C)]
pub struct Asset(pub [u64; 3], pub u32, pub u32);

// Only the leading Vec is read directly. The trailing table is the model's
// stand-in for the separate resolver, not a claim about its backing store.
#[repr(C)]
pub struct Meta(pub Vec<Asset>, pub Table);

#[repr(C)]
pub struct Resolution<'a>(pub [u64; 2], pub &'a Table);

#[repr(C)]
pub struct Value {
    pub unknown: [u64; 6],
    pub price: u64,
}
pub type Prices = Map<Key, Value>;
pub type PolicyMap = [u64; 7];
pub type TrackerMap = [u64; 4];
pub type Entry = MaybeUninit<[u64; 6]>;
pub type Removed = MaybeUninit<[u64; 5]>;

#[repr(C)]
pub struct Oracle(pub Prices, pub [u64; 4], pub PolicyMap, pub TrackerMap);

#[repr(C)]
pub struct Request<'a>(
    pub Option<i64>,
    pub Key,
    pub u64,
    pub &'a Meta,
    pub u64,
    pub Stamp,
    pub u8,
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Policy(pub usize, pub f64, pub Mode, pub bool, pub bool);

#[repr(u8)]
#[derive(Clone, Copy)]
pub enum Mode {
    Active,
    Passive,
    Disabled,
}

// Only tag 100 and the first payload word are observed on this path.
#[repr(C)]
pub struct Error {
    pub tag: u16,
    pub index: usize,
    pub other: MaybeUninit<[u64; 13]>,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp(pub NonZeroU32, pub u32, pub u32);

#[repr(C)]
pub struct Tracker {
    pub limit: f64,
    pub first: Option<Stamp>,
    pub last: Option<Stamp>,
}
