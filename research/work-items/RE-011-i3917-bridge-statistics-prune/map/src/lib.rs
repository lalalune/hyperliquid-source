//! Sorted map that is a ring of rows while small and a tree when large, and the
//! account address. Only what the statistics step needs.
use std::collections::{BTreeMap, VecDeque, btree_map};
use std::hash::{Hash, Hasher};

/// A new key moves a ring of this length to a tree.
const RING_LIMIT: usize = 64;

/// Account address. It is hashed as 20 plain bytes, without a length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

#[derive(Debug)]
pub enum SmallMap<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Ring { rows: &'a mut VecDeque<(K, V)>, index: usize, key: K },
    Tree(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Ring { rows: &'a mut VecDeque<(K, V)>, index: usize },
    Tree(btree_map::OccupiedEntry<'a, K, V>),
}

impl<K: Ord, V> SmallMap<K, V> {
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        let found = match self {
            Self::Ring(rows) => {
                let found = rows.binary_search_by(|(k, _)| k.cmp(&key));
                if found.is_err() && rows.len() >= RING_LIMIT {
                    *self = Self::Tree(std::mem::take(rows).into_iter().collect());
                }
                found
            }
            Self::Tree(_) => Ok(0),
        };
        match self {
            Self::Ring(rows) => match found {
                Ok(index) => Entry::Occupied(OccupiedEntry::Ring { rows, index }),
                Err(index) => Entry::Vacant(VacantEntry::Ring { rows, index, key }),
            },
            Self::Tree(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Tree(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Tree(entry)),
            },
        }
    }

    /// Keep the rows whose key passes. The tree is rebuilt, which the node does
    /// not do: its own version is a separate function and is not modelled here.
    #[inline(never)]
    pub fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        match self {
            Self::Ring(rows) => rows.retain(|(key, _)| keep(key)),
            Self::Tree(tree) => {
                *tree = std::mem::take(tree).into_iter().filter(|(key, _)| keep(key)).collect();
            }
        }
    }
}

impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V {
        match self {
            Self::Occupied(OccupiedEntry::Ring { rows, index }) => &mut rows[index].1,
            Self::Occupied(OccupiedEntry::Tree(entry)) => entry.into_mut(),
            Self::Vacant(VacantEntry::Ring { rows, index, key }) => {
                rows.insert(index, (key, V::default()));
                &mut rows[index].1
            }
            Self::Vacant(VacantEntry::Tree(entry)) => entry.insert(V::default()),
        }
    }
}
