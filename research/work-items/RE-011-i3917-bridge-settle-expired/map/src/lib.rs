//! Sorted map with two forms, the account address and the vote rows. Names are
//! ours; layouts come from the target.
use std::collections::{btree_map, vec_deque, BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);
impl std::hash::Hash for Address {
    #[inline]
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) { state.write(&self.0) }
}
pub type Users = BTreeSet<Address>;

/// Sorted rows in a deque while there are few, a tree when there are many.
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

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
    pub fn new() -> Self {
        L1Map::Small(VecDeque::new())
    }

    pub fn iter(&self) -> MapIter<'_, K, V> {
        MapIter {
            entries: match self {
                L1Map::Small(e) => Entries::Small(e.iter()),
                L1Map::Large(e) => Entries::Large(e.iter()),
            },
        }
    }

    pub fn keys(&self) -> Keys<'_, K, V> {
        Keys(self.iter())
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            L1Map::Small(e) => {
                let at = e.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                e.get(at).map(|(_, v)| v)
            }
            L1Map::Large(e) => e.get(key),
        }
    }

    pub fn remove(&mut self, key: &K) -> Option<V> {
        match self {
            L1Map::Small(e) => {
                let at = e.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
                e.remove(at).map(|(_, v)| v)
            }
            L1Map::Large(e) => {
                let removed = e.remove(key);
                if e.len() < 32 {
                    let rest = std::mem::take(e);
                    *self = L1Map::Small(rest.into_iter().collect());
                }
                removed
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Claim {
    pub user: Address,
    pub amount: u64,
}

#[repr(C)]
pub struct Voters {
    pub info: [u64; 4],
    pub users: L1Map<Address, ()>,
}

pub struct Votes {
    /// Ok while the event has one agreed claim.
    pub agreed: Result<Claim, ()>,
    pub by_claim: L1Map<Claim, Voters>,
}

const RING_LIMIT: usize = 64;
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small { rows: &'a mut VecDeque<(K, V)>, index: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small { rows: &'a mut VecDeque<(K, V)>, index: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        let found = match self {
            Self::Small(rows) => {
                let found = rows.binary_search_by(|(k, _)| k.cmp(&key));
                if found.is_err() && rows.len() >= RING_LIMIT {
                    *self = Self::Large(std::mem::take(rows).into_iter().collect());
                }
                found
            }
            Self::Large(_) => Ok(0),
        };
        match self {
            Self::Small(rows) => match found {
                Ok(index) => Entry::Occupied(OccupiedEntry::Small { rows, index }),
                Err(index) => Entry::Vacant(VacantEntry::Small { rows, index, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }

    /// Keep the rows whose key passes. The tree is rebuilt, which the node does
    /// not do: its own version is a separate function and is not modelled here.
    #[inline(never)]
    pub fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        match self {
            Self::Small(rows) => rows.retain(|(key, _)| keep(key)),
            Self::Large(tree) => {
                *tree = std::mem::take(tree).into_iter().filter(|(key, _)| keep(key)).collect();
            }
        }
    }
}

impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        match self {
            Self::Occupied(OccupiedEntry::Small { rows, index }) => &mut rows[index].1,
            Self::Occupied(OccupiedEntry::Large(entry)) => entry.into_mut(),
            Self::Vacant(VacantEntry::Small { rows, index, key }) => {
                rows.insert(index, (key, V::default()));
                &mut rows[index].1
            }
            Self::Vacant(VacantEntry::Large(entry)) => entry.insert(V::default()),
        }
    }
}
