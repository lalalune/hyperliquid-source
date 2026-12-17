#![forbid(unsafe_code)]

use std::collections::{btree_map, BTreeMap, VecDeque};
use std::panic::Location;

#[inline(never)]
pub fn bug_log(_fatal: bool, _loc: &'static Location<'static>) {}

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K, V> Default for L1Map<K, V> {
    fn default() -> Self {
        Self::Small(VecDeque::new())
    }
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

impl<K: Ord, V> L1Map<K, V> {
    #[inline(never)]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        match self {
            Self::Small(deque) => {
                let mut i = 0;
                while i < deque.len() {
                    if deque[i].0 == key {
                        return Entry::Occupied(OccupiedEntry::Small { map: deque, idx: i });
                    }
                    if deque[i].0 > key {
                        break;
                    }
                    i += 1;
                }
                Entry::Vacant(VacantEntry::Small {
                    map: deque,
                    idx: i,
                    key,
                })
            }
            Self::Large(tree) => match tree.entry(key) {
                btree_map::Entry::Vacant(v) => Entry::Vacant(VacantEntry::Large(v)),
                btree_map::Entry::Occupied(o) => Entry::Occupied(OccupiedEntry::Large(o)),
            },
        }
    }
}

impl<'a, K: Ord, V: Default> Entry<'a, K, V> {
    #[inline(never)]
    pub fn or_default(self) -> &'a mut V {
        match self {
            Self::Occupied(OccupiedEntry::Small { map, idx }) => &mut map[idx].1,
            Self::Occupied(OccupiedEntry::Large(o)) => o.into_mut(),
            Self::Vacant(VacantEntry::Small { map, idx, key }) => {
                map.insert(idx, (key, V::default()));
                &mut map[idx].1
            }
            Self::Vacant(VacantEntry::Large(v)) => v.insert(V::default()),
        }
    }
}
