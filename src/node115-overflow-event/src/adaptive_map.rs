//! Adaptive small map. Node #115 0x3cded00 (1177 B) is the AdaptiveMap<Kind, Site>::insert
//! instance used by the checked-arithmetic event recorder (crate::overflow_event).
//!
//! Observed in the target: a VecDeque<(K, V)> while small that becomes a
//! BTreeMap<K, V> when a new key misses at 64 entries, and returns to a deque
//! when the map is below 32 entries at the next insert. The insert goes through
//! an Entry API: its small occupied path and its vacant path both bounds-check
//! the deque index with the panic message "Out of bounds access" (shared with
//! base::l1_map, see src/node115-base/src/l1_map.rs, whose entry logic this mirrors).
//!
//! Status (not matched): this source rebuilds 0x3cded00 with the same control flow,
//! calls and length (1187 B against 1177 B). Two differences remain: the small-path
//! dispatch on the search result is test al,1 here and cmp rax,1 in the target, and
//! stack slots for the B-tree IntoIter and the spilled return pointer are ordered
//! differently.

use std::collections::{btree_map, BTreeMap, VecDeque};

pub enum AdaptiveMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> AdaptiveMap<K, V> {
    pub const fn new() -> Self {
        AdaptiveMap::Small(VecDeque::new())
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self.entry(key) {
            Entry::Occupied(entry) => Some(std::mem::replace(entry.into_mut(), value)),
            Entry::Vacant(entry) => {
                entry.insert(value);
                None
            }
        }
    }

    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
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
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),
                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),
            },
        }
    }

    #[inline]
    fn demote_if_small(&mut self, minimum: usize) {
        if let Self::Large(tree) = self
            && tree.len() < minimum
        {
            *self = Self::Small(std::mem::take(tree).into_iter().collect());
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            AdaptiveMap::Small(deque) => deque.binary_search_by(|(k, _)| k.cmp(key)).ok().map(|i| &deque[i].1),
            AdaptiveMap::Large(map) => map.get(key),
        }
    }

    pub fn len(&self) -> usize {
        match self {
            AdaptiveMap::Small(deque) => deque.len(),
            AdaptiveMap::Large(map) => map.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// True while the entries live in the BTreeMap representation.
    pub fn is_large(&self) -> bool {
        matches!(self, AdaptiveMap::Large(_))
    }
}

impl<K: Ord, V> Default for AdaptiveMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

/// Entry view into an `AdaptiveMap<K, V>` mirroring node #115 `base/src/l1_map/entry.rs`.
pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

/// Vacant entry view into `AdaptiveMap<K, V>`.
pub enum VacantEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
        key: K,
    },
    Large(btree_map::VacantEntry<'a, K, V>),
}

/// Occupied entry view into `AdaptiveMap<K, V>`.
pub enum OccupiedEntry<'a, K, V> {
    Small {
        map: &'a mut VecDeque<(K, V)>,
        idx: usize,
    },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(entry) => entry.into_mut(),
        }
    }
}

impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    /// Insert the value and borrow it in place.
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V {
        self.insert_entry(value).into_mut()
    }

    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => {
                map.insert(idx, (key, value));
                OccupiedEntry::Small { map, idx }
            }
            Self::Large(entry) => OccupiedEntry::Large(entry.insert_entry(value)),
        }
    }
}
