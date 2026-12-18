//! MIT. L1Map insertion subset for node #115.
//! Adapted from RE-001-node115-l1map-payload-inserts and
//! RE-001-node115-foundation-l1map-insert-wave4.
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

#[cfg(diagnostic)]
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
    fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }

    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, *idx),
            Self::Large(e) => e.get_mut(),
        }
    }
    #[cfg_attr(composite, inline)]
    fn row_mut(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
        &mut map[idx].1
    }
}

#[cfg(composite)]
impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    /// Insert the value and borrow it in place.
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        match self.insert_entry(value) {
            OccupiedEntry::Small { map, idx } => OccupiedEntry::row_mut(map, idx),
            OccupiedEntry::Large(entry) => entry.into_mut(),
        }
    }

    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        if let Self::Small { map, idx, key } = self {
            map.insert(idx, (key, value));
            return OccupiedEntry::Small { map, idx };
        }
        let Self::Large(entry) = self else { unreachable!() };
        OccupiedEntry::Large(entry.insert_entry(value))
    }
}

#[cfg(composite)]
impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => Self::row_mut(map, idx),
            Self::Large(entry) => entry.into_mut(),
        }
    }
}

impl<K: Ord, V> L1Map<K, V> {
    #[cfg(diagnostic)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let (entry, value) = (self.entry(key), value);
        match entry {
            Entry::Occupied(mut entry) => Some(entry.insert(value)),
            Entry::Vacant(entry) => {
                entry.insert_entry(value).get_mut();
                None
            }
        }
    }

    #[cfg(composite)]
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        let put = |entry: Entry<'_, K, V>| match entry {
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
            Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value)),
        };
        put(self.entry(key))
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
