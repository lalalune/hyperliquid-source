//! MIT. L1Map insertion subset for node #115, including returned occupied entries.
//! Adapted from src/node115-base/src/l1_map.rs and the repository's
//! RE-009-node115-abci-outcome-map-conversions/probe/insert.rs.
use std::collections::{BTreeMap, VecDeque, btree_map};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        let (ring, tree) = match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                (Some((map, idx)), None)
            }
            Self::Large(e) => (None, Some(e.insert_entry(value))),
        };
        match (ring, tree) {
            (Some((map, idx)), _) => OccupiedEntry::Small { map, idx },
            (_, Some(e)) => OccupiedEntry::Large(e),
            _ => unreachable!(),
        }
    }
}

impl<K: Ord, V> OccupiedEntry<'_, K, V> {
    #[cfg(not(control))]
    fn get(&self) -> &V {
        match self {
            Self::Small { map, idx } => Self::row(map, *idx),
            Self::Large(e) => e.get(),
        }
    }
    #[cfg(not(control))]
    fn row(map: &VecDeque<(K, V)>, idx: usize) -> &V {
        &map[idx].1
    }

    fn row_mut(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
        &mut map[idx].1
    }

    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, *idx),
            Self::Large(e) => e.get_mut(),
        }
    }
}

impl<K: Ord, V: Copy> L1Map<K, V> {
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(mut entry) => {
                #[cfg(control)]
                return Some(std::mem::replace(entry.get_mut(), value));
                #[cfg(not(control))]
                {
                    let old = *entry.get();
                    *entry.get_mut() = value;
                    Some(old)
                }
            }
            Entry::Vacant(entry) => {
                entry.insert_entry(value).get_mut();
                None
            }
        }
    }

    #[inline]
    fn demote_if_small(&mut self, limit: usize) {
        if let Self::Large(tree) = self
            && tree.len() < limit
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote_if_small(32);
        let position = if let Self::Small(rows) = self {
            let position = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if position.is_err() && rows.len() >= 64 {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(position)
        } else {
            None
        };

        match self {
            Self::Small(map) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(e) => Entry::Vacant(VacantEntry::Large(e)),
                btree_map::Entry::Occupied(e) => Entry::Occupied(OccupiedEntry::Large(e)),
            },
        }
    }
}
