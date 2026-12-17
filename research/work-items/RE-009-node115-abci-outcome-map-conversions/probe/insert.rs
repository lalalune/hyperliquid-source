//! `L1Map::insert` over the second copy's pair type. Entry API and thresholds follow
//! src/node115-base/src/l1_map.rs. `VacantEntry::insert_entry` differs: it keeps the ring and
//! tree results apart until both are known, so the tree result is not live across the ring insert.
include!("alloc.rs");
extern crate up;
use std::collections::{BTreeMap, VecDeque, btree_map};
use up::*;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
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

impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(*idx).expect("Out of bounds access").1,
            Self::Large(e) => e.get_mut(),
        }
    }
    fn insert(&mut self, value: V) -> V {
        std::mem::replace(self.get_mut(), value)
    }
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

impl<K: Ord, V> L1Map<K, V> {
    fn demote(&mut self) {
        if let Self::Large(t) = self
            && t.len() < 32
        {
            *self = Self::Small(std::mem::take(t).into_iter().collect());
        }
    }
    fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote();
        let position = if let Self::Small(rows) = self {
            let p = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if p.is_err() && rows.len() >= 64 {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(p)
        } else {
            None
        };
        match self {
            Self::Small(rows) => match position.expect("compact map was searched") {
                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),
                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),
            },
            Self::Large(t) => match t.entry(key) {
                btree_map::Entry::Vacant(e) => Entry::Vacant(VacantEntry::Large(e)),
                btree_map::Entry::Occupied(e) => Entry::Occupied(OccupiedEntry::Large(e)),
            },
        }
    }
    #[inline(never)]
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        match self.entry(k) {
            Entry::Occupied(mut e) => Some(e.insert(v)),
            Entry::Vacant(e) => {
                e.insert_entry(v).get_mut();
                None
            }
        }
    }
}

fn main() {
    use std::hint::black_box as b;
    b(push as fn(_, _));
    b(build as fn(_) -> _);
    b(L1Map::<u64, Bundle>::insert as fn(_, _, _) -> _);
}
