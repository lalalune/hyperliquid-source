//! Types of the bridge vote tracker. Names are ours; layouts come from the target.
#![forbid(unsafe_code)]
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

pub type Address = [u8; 20];
pub type Users = BTreeSet<Address>;

/// Sorted deque while small, tree from 32 entries on.
#[derive(Clone)]
pub enum Rep<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[derive(Clone)]
pub struct L1Map<K, V>(Rep<K, V>);

pub enum Entries<'a, K, V> {
    Small(vec_deque::Iter<'a, (K, V)>),
    Large(btree_map::Iter<'a, K, V>),
}

impl<'a, K, V> Iterator for Entries<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Entries::Small(e) => e.next().map(|(k, v)| (k, v)),
            Entries::Large(e) => e.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Entries::Small(e) => e.size_hint(),
            Entries::Large(e) => e.size_hint(),
        }
    }
}

pub struct MapIter<'a, K, V> {
    entries: Entries<'a, K, V>,
}

impl<'a, K, V> Iterator for MapIter<'a, K, V> {
    type Item = (&'a K, &'a V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.entries.size_hint()
    }
}

pub struct Keys<'a, K, V>(MapIter<'a, K, V>);

impl<'a, K, V> Iterator for Keys<'a, K, V> {
    type Item = &'a K;
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next().map(|(k, _)| k)
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K: Ord, V> L1Map<K, V> {
    /// Rows of 272 bytes and more never return to the deque (#115 0x4dde7e0).
    const FLOOR: usize = if std::mem::size_of::<(K, V)>() >= 272 { 0 } else { 32 };
    pub fn iter_mut(&mut self) -> MapIterMut<'_, K, V> {
        MapIterMut {
            entries: match &mut self.0 {
                Rep::Small(e) => EntriesMut::Small(e.iter_mut()),
                Rep::Large(e) => EntriesMut::Large(e.iter_mut()),
            },
        }
    }

    pub fn new() -> Self {
        L1Map(Rep::Small(VecDeque::new()))
    }

    pub fn iter(&self) -> MapIter<'_, K, V> {
        MapIter {
            entries: match &self.0 {
                Rep::Small(e) => Entries::Small(e.iter()),
                Rep::Large(e) => Entries::Large(e.iter()),
            },
        }
    }

    pub fn key_set(&self) -> BTreeSet<K> where K: Clone { self.keys().cloned().collect() }
    pub fn keys(&self) -> Keys<'_, K, V> {
        Keys(self.iter())
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match &self.0 {
            Rep::Small(e) => {
                let at = e.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                e.get(at).map(|(_, v)| v)
            }
            Rep::Large(e) => e.get(key),
        }
    }

    #[inline(never)]
    pub fn remove(&mut self, key: &K) -> Option<V> {
        match &mut self.0 {
            Rep::Small(e) => {
                let at = e.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                e.remove(at).map(|(_, v)| v)
            }
            Rep::Large(e) => {
                let removed = e.remove(key);
                if e.len() < Self::FLOOR {
                    let rest = std::mem::take(e);
                    self.0 = Rep::Small(rest.into_iter().collect());
                }
                removed
            }
        }
    }
}

pub struct MapIterMut<'a, K, V> {
    entries: EntriesMut<'a, K, V>,
}
impl<'a, K, V> Iterator for MapIterMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.entries.next()
    }
}
pub enum EntriesMut<'a, K, V> {
    Small(vec_deque::IterMut<'a, (K, V)>),
    Large(btree_map::IterMut<'a, K, V>),
}
impl<'a, K, V> Iterator for EntriesMut<'a, K, V> {
    type Item = (&'a K, &'a mut V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            EntriesMut::Small(e) => e.next().map(|(k, v)| (&*k, v)),
            EntriesMut::Large(e) => e.next(),
        }
    }
}


pub type Hash = [u8; 32];
#[derive(Clone, Copy)]
pub struct Signature(pub [u64; 9]);

#[derive(Clone)]
#[repr(C)]
pub struct Voters {
    pub signers: L1Map<Hash, Signature>,
    pub users: L1Map<Address, Signature>,
}
#[repr(C)]
pub struct Votes {
    pub by_claim: L1Map<Hash, Voters>,
    pub agreed: Result<Hash, ()>,
}
pub struct Quorum {
pub claim: Hash,
pub signers: L1Map<Hash, Signature>,
pub users: L1Map<Address, Signature>,
}
pub type Row = (u64, Quorum);
pub struct Share(pub f64);
#[repr(C)]
pub struct VoteTracker {
    pub head: [u64; 3],
    pub votes: L1Map<u64, Votes>,
    pub share: Share,
}
#[repr(C)]
pub struct ValidatorSet {
    pub head: [u64; 11],
    pub quorum: u64,
}
#[inline(never)]
pub fn push_row(out: &mut Vec<Row>, row: Row) {
    out.push(row)
}
impl Quorum {
    #[inline]
    pub fn new(claim: &Hash, voters: &Voters) -> Self {
        Quorum { claim: *claim, signers: voters.signers.clone(), users: voters.users.clone() }
    }
}

pub struct Open<'a, V, F>(pub MapIterMut<'a, u64, V>, pub F);
impl<'a, V, F: Fn(&V) -> bool> Iterator for Open<'a, V, F> {
    type Item = (&'a u64, &'a mut V);
    fn next(&mut self) -> Option<Self::Item> {
        loop { let (k, v) = self.0.next()?; if (self.1)(v) { return Some((k, v)); } }
    }
}

pub enum IntoEntries<K, V> {
    Small(vec_deque::IntoIter<(K, V)>),
    Large(btree_map::IntoIter<K, V>),
}
impl<K, V> Iterator for IntoEntries<K, V> {
    type Item = (K, V);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            IntoEntries::Small(e) => e.next(),
            IntoEntries::Large(e) => e.next(),
        }
    }
    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            IntoEntries::Small(e) => e.size_hint(),
            IntoEntries::Large(e) => e.size_hint(),
        }
    }
}
impl<K, V> IntoIterator for L1Map<K, V> {
    type Item = (K, V);
    type IntoIter = IntoEntries<K, V>;
    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        match self.0 {
            Rep::Small(e) => IntoEntries::Small(e.into_iter()),
            Rep::Large(e) => IntoEntries::Large(e.into_iter()),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn len(&self) -> usize {
        match &self.0 {
            Rep::Small(e) => e.len(),
            Rep::Large(e) => e.len(),
        }
    }
    #[inline(never)]
    pub fn split_off(&mut self, key: &K) -> Self {
        match &mut self.0 {
            Rep::Small(e) => {
                let idx = e.binary_search_by(|(k, _)| k.cmp(key)).unwrap_or_else(|i| i);
                L1Map(Rep::Small(e.split_off(idx)))
            }
            Rep::Large(e) => {
                let right = e.split_off(key);
                let out = if right.len() < Self::FLOOR {
                    L1Map(Rep::Small(right.into_iter().collect()))
                } else {
                    L1Map(Rep::Large(right))
                };
                if e.len() < Self::FLOOR {
                    let rest = std::mem::take(e);
                    self.0 = Rep::Small(rest.into_iter().collect());
                }
                out
            }
        }
    }
}
#[repr(C)]
pub struct VoteTracker2 {
    pub head: [u64; 3],
    pub votes: L1Map<u64, Votes>,
    pub share: Share,
    pub second_fraction: f64,
}

#[inline(never)]
pub fn push_u64(out: &mut Vec<u64>, x: u64) { out.push(x) }

impl<K, V> L1Map<K, V> {
    pub fn from_deque(d: VecDeque<(K, V)>) -> Self {
        L1Map(Rep::Small(d))
    }
    pub fn from_tree(t: BTreeMap<K, V>) -> Self {
        L1Map(Rep::Large(t))
    }
}
