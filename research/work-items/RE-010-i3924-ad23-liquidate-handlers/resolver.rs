// SPDX-License-Identifier: MIT
//! Independent offline classifier and plan used by the three Liquidate handlers.
#![allow(dead_code)]
#[cfg(test)]
use crate::replay;
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
pub type Key = [u8; 20];
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

#[repr(C)]
pub struct Dex {
    pub infos: Vec<[u64; 10]>,
    pub opaque: [u8; 0x378 - 24],
    /// A niche witness. Only the first 64 bits at +0x378 are tested.
    pub marker: Option<Vec<u8>>,
    pub tail: [u8; 0x510 - 0x378 - 24],
}

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    // Storage and owned alternatives witness the observed layout and
    // out-of-line drop. Their names and tags carry no domain inference.
    Opaque([u128; 6]),
    Strings(Vec<String>),
    Nested(Vec<Vec<String>>),
    Rows(BTreeMap<u64, String>),
    Lists(BTreeMap<String, Vec<usize>>),
    Denied = 0x24,
    RepeatedAsset(u64) = 0x25,
    RepeatedDefault = 0x26,
    TradingRejected = 0x62,
    UnknownAsset(u64) = 0x64,
    DexRejected(u64) = 0x65,
    Mismatch(Key, Key) = 0x80,
    NoDex = 0x156,
    TooMany(std::mem::MaybeUninit<*const u8>) = 0x158,
    Spot(std::mem::MaybeUninit<u64>) = 0x174,
    UnknownSpot = 0x195,
    Last = 0x1a1,
}

pub enum Asset {
    Perp(u64),
    Spot(u64),
}

/// Fixture domain for 0x46aac00. There are no outcomes or blocked pairs.
/// Perpetual rows use the actual per-DEX length and 10,000-wide partition.
#[inline(never)]
pub fn asset(id: u32, dexes: &Vec<Dex>, spot: &Vec<[u64; 4]>) -> Result<Asset, Error> {
    #[cfg(test)]
    replay::lookup(id);
    let n = u64::from(id);
    let n = match n {
        0..10_000 => n,
        10_000..110_000 => {
            let i = n - 10_000;
            return if (i as usize) < spot.len() {
                Ok(Asset::Spot(i))
            } else {
                Err(Error::UnknownSpot)
            };
        }
        110_000..100_000_000 => n - 100_000,
        _ => return Err(Error::UnknownSpot),
    };
    if dexes
        .get((n / 10_000) as usize)
        .is_some_and(|dex| ((n % 10_000) as usize) < dex.infos.len())
    {
        Ok(Asset::Perp(n))
    } else {
        Err(Error::UnknownAsset(n))
    }
}

pub struct Prepared {
    pub by_asset: Map<u64, Key>,
    pub liquidators: Vec<Key>,
    pub default: Key,
}

// The request and intermediate maps use sorted logical order. iter() adapts
// the two iterator projections of node115-alt-trading-first-party/src/l1_map.rs.
pub enum Rows<'a, K, V> {
    Ring(vec_deque::Iter<'a, (K, V)>),
    Tree(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Rows<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next().map(|(k, v)| (k, v)),
            Self::Tree(t) => next_tree(t),
        }
    }
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn empty() -> Self {
        Self::Ring(VecDeque::new())
    }

    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Ring(rows) => rows.len(),
            Self::Tree(rows) => rows.len(),
        }
    }

    #[inline]
    pub fn iter(&self) -> Rows<'_, K, V> {
        match self {
            Self::Ring(rows) => Rows::Ring(rows.iter()),
            Self::Tree(rows) => Rows::Tree(rows.iter()),
        }
    }

    #[inline(never)]
    pub fn upsert(&mut self, key: &K, value: V) -> Option<V>
    where
        K: Copy,
    {
        let key = *key;
        if let Self::Tree(rows) = self {
            if rows.len() < 32 {
                *self = Self::Ring(std::mem::take(rows).into_iter().collect());
            }
        }
        // Fresh maps only grow. Both target insertion helpers compare length
        // with 64 on a deque miss. Tree-to-ring shrink is unreachable here.
        if let Self::Ring(rows) = self {
            match rows.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(i) => return Some(std::mem::replace(&mut rows[i].1, value)),
                Err(i) if rows.len() < 64 => {
                    rows.insert(i, (key, value));
                    return None;
                }
                Err(_) => *self = Self::Tree(std::mem::take(rows).into_iter().collect()),
            }
        }
        let Self::Tree(rows) = self else {
            unreachable!()
        };
        rows.insert(key, value)
    }
}

pub enum OwnedRows<K: Ord, V> {
    Ring(vec_deque::IntoIter<(K, V)>),
    Tree(btree_map::IntoIter<K, V>),
}
impl<K: Ord, V> Iterator for OwnedRows<K, V> {
    type Item = (K, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(r) => r.next(),
            Self::Tree(t) => t.next(),
        }
    }
}
impl<K: Ord, V> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = OwnedRows<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Ring(r) => OwnedRows::Ring(r.into_iter()),
            Self::Tree(t) => OwnedRows::Tree(t.into_iter()),
        }
    }
}
/// 0x3ddbe40 rejects the default as an explicit row before transposing
/// any other row. The owned output orders the default first.
#[inline(never)]
pub fn prepare(default: Key, rows: Map<Key, BTreeSet<u64>>) -> Result<Prepared, Error> {
    #[cfg(test)]
    replay::normalized(&default, &rows);
    let repeated = match &rows {
        Map::Ring(r) => r.binary_search_by(|(k, _)| k.cmp(&default)).is_ok(),
        Map::Tree(t) => t.contains_key(&default),
    };
    if repeated {
        return Err(Error::RepeatedDefault);
    }
    let mut out = Prepared {
        by_asset: Map::empty(),
        liquidators: vec![default],
        default,
    };
    for (key, assets) in rows {
        out.liquidators.push(key);
        for n in assets {
            if out.by_asset.upsert(&n, key).is_some() {
                return Err(Error::RepeatedAsset(n));
            }
        }
    }
    Ok(out)
}

#[inline(never)]
pub fn next_tree<'a, K, V>(it: &mut btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> {
    it.next()
}
