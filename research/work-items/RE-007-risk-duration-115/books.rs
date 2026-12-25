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
    pub unknown: [u64; 6],
    pub price: u64,
}
pub type Prices = Map<Key, Value>;
#[inline]
pub fn lookup<'a>(prices: &'a Prices, which: &Key) -> Option<&'a Value> {
    let copy = *which;

    match prices {
        Map::Small(v) => v
            .binary_search_by(|(k, _)| k.cmp(&copy))
            .ok()
            .and_then(|i| v.get(i))
            .map(|x| &x.1),
        Map::Tree(m) => m.get(&copy),
    }
}

// The storage after Prices is opaque here. Only references into the two
// map-shaped regions are passed to external helpers.
pub type PolicyMap = [u64; 7];
pub type TrackerMap = [u64; 4];
pub type Entry = std::mem::MaybeUninit<[u64; 9]>;
pub type Removed = std::mem::MaybeUninit<[u64; 5]>;
use std::{mem::MaybeUninit, num::NonZeroU32};

#[repr(C)]
pub struct Oracle {
    pub prices: Prices,
    pub unknown: MaybeUninit<[u64; 4]>,
    pub policy: PolicyMap,
    pub trackers: TrackerMap,
}

// 0x4209b40..0x4209b52 writes the mode, enabled and extra bytes separately.
#[repr(C)]
pub struct Policy {
    pub other: MaybeUninit<u64>,
    pub tolerance: f64,
    pub mode: u8,
    pub enabled: bool,
    pub extra: MaybeUninit<u8>,
}

#[repr(C)]
pub struct Current {
    pub tag: u16,
    pub price: MaybeUninit<u64>,
    pub opaque: MaybeUninit<[u64; 13]>,
}

// Only the nonzero first word and the 12-byte copy are material here.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp(pub NonZeroU32, pub u32, pub u32);

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Tracker {
    pub limit: f64,
    pub first: Option<Stamp>,
    pub last: Option<Stamp>,
}

// Separate argument types model a borrowed key and independent by-value
// copies. Each call observes only the two initialized selector bytes.
#[repr(C, align(8))]
pub struct PolicyKey(pub u8, pub Special, pub MaybeUninit<[u8; 14]>);
#[repr(C, align(8))]
pub struct EntryKey(pub u8, pub Special, pub MaybeUninit<[u8; 14]>);
#[repr(C, align(8))]
pub struct ClearKey(pub u8, pub Special, pub MaybeUninit<[u8; 14]>);

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Current>() == 120 && offset_of!(Current, price) == 8);
    assert!(size_of::<Policy>() == 24 && offset_of!(Policy, mode) == 16);
    assert!(offset_of!(Policy, enabled) == 17 && offset_of!(Policy, extra) == 18);
    assert!(offset_of!(Oracle, policy) == 64 && offset_of!(Oracle, trackers) == 120);
    assert!(size_of::<Tracker>() == 32 && offset_of!(Tracker, first) == 8);
    assert!(size_of::<Option<Stamp>>() == 12 && offset_of!(Tracker, last) == 20);
    assert!(size_of::<Key>() == 16 && size_of::<(Key, Value)>() == 72);
    assert!(offset_of!(Value, price) == 48);
};
