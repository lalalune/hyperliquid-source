// SPDX-License-Identifier: MIT
//! RE-010 #3924, Liquidate normalized group conversion on Linux x86-64 #115.
#![forbid(unsafe_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};
pub type Key = [u8; 20];
pub enum Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

// Only the two initialized error cases have observed semantics here.
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Opaque([u128; 6]),
    RepeatedAsset(u64) = 0x25,
    RepeatedDefault = 0x26,
    Last = 0x1a1,
}

pub struct Prepared {
    pub default: Key,
    pub by_asset: Map<u64, Key>,
    pub liquidators: Vec<Key>,
}

impl<K: Ord, V> Map<K, V> {
    #[inline]
    pub fn empty() -> Self {
        Self::Ring(VecDeque::new())
    }

    #[inline(never)]
    fn upsert(&mut self, key: K, value: V) -> Option<V> {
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
            Self::Tree(t) => OwnedRows::Tree(t.into_iter()),
            Self::Ring(r) => OwnedRows::Ring(r.into_iter()),
        }
    }
}
/// 0x3ddbe40 rejects the default as an explicit row before transposing
/// any other row. The owned output orders the default first.
#[inline(never)]
pub fn prepare(default: Key, rows: Map<Key, BTreeSet<u64>>) -> Result<Prepared, Error> {
    let repeated = match &rows {
        Map::Ring(r) => r.binary_search_by(|(k, _)| k.cmp(&default)).is_ok(),
        Map::Tree(t) => t.contains_key(&default),
    };
    if repeated {
        return Err(Error::RepeatedDefault);
    }
    let mut out = Prepared::new(default);
    for (key, assets) in rows {
        out.liquidators.push(key);
        for n in assets {
            if out.by_asset.upsert(n, key).is_some() {
                return Err(Error::RepeatedAsset(n));
            }
        }
    }
    Ok(out)
}

impl Prepared {
    #[inline(always)]
    pub fn new(default: Key) -> Self {
        Prepared {
            by_asset: Map::empty(),
            liquidators: vec![default],
            default,
        }
    }
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Key>() == 20);
    assert!(size_of::<(Key, BTreeSet<u64>)>() == 48);
    assert!(size_of::<(u64, Key)>() == 32);
    assert!(size_of::<Prepared>() == 80);
    assert!(offset_of!(Prepared, liquidators) == 0);
    assert!(offset_of!(Prepared, by_asset) == 24);
    assert!(offset_of!(Prepared, default) == 56);
    assert!(size_of::<Result<Prepared, Error>>() == 112);
};

#[cfg(test)]
mod replay;
