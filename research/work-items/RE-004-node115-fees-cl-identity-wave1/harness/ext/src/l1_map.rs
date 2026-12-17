// Call-boundary model of node #115 `base/src/l1_map` (`L1Map` / `Entry`); it
// lives outside `l1` in the node, so its generics are instantiated in the
// caller's crate and called directly.
//
// The type shapes follow the merged foundation reconstruction
// (`research/work-items/RE-012-node115-wave20-fp-base-node-forks-census`);
// the fee code only calls `entry` and `Entry::or_default` out of line, so
// nothing in this module is a compared body of this packet.
use std::collections::{btree_map, BTreeMap, VecDeque};

pub enum Entry<'a, K, V> {
    Vacant(VacantEntry<'a, K, V>),
    Occupied(OccupiedEntry<'a, K, V>),
}

pub enum VacantEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}

pub enum OccupiedEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}

impl<'a, K: Ord, V> Entry<'a, K, V> {
    pub fn or_default(self) -> &'a mut V
    where
        V: Default,
    {
        match self {
            Entry::Occupied(OccupiedEntry::Small { map, idx }) => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Entry::Occupied(OccupiedEntry::Large(e)) => e.into_mut(),
            Entry::Vacant(VacantEntry::Small { map, idx, key }) => {
                map.insert(idx, (key, V::default()));
                &mut map.get_mut(idx).expect("Out of bounds access").1
            }
            Entry::Vacant(VacantEntry::Large(e)) => e.insert(V::default()),
        }
    }
}

/// Deque-backed sorted map or B-tree; the second variant sits in the deque
/// capacity niche (default image `{0, 8, 0, 0}`).
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        L1Map::Small(VecDeque::new())
    }
}

impl<K: Ord, V> L1Map<K, V> {
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self {
            L1Map::Small(map) => match map.binary_search_by(|(k, _)| k.cmp(&key)) {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map, idx, key }),
            },
            L1Map::Large(map) => match map.entry(key) {
                btree_map::Entry::Vacant(e) => Entry::Vacant(VacantEntry::Large(e)),
                btree_map::Entry::Occupied(e) => Entry::Occupied(OccupiedEntry::Large(e)),
            },
        }
    }
}
