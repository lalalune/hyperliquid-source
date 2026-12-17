// Clean-room probe for node #115 0x3ceb040 and 0x3ceb5a0 (issue #3923). MIT.
// Local names. Entry, insert and 64/32 limits follow src/node115-base/src/l1_map.rs.
use std::collections::{BTreeMap, VecDeque, btree_map};
#[derive(Clone)]
pub enum L1Map<K, V> { Small(VecDeque<(K, V)>), Large(BTreeMap<K, V>) }
pub enum Entry<'a, K, V> { Vacant(VacantEntry<'a, K, V>), Occupied(OccupiedEntry<'a, K, V>) }
pub enum VacantEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize, key: K },
    Large(btree_map::VacantEntry<'a, K, V>),
}
pub enum OccupiedEntry<'a, K, V> {
    Small { map: &'a mut VecDeque<(K, V)>, idx: usize },
    Large(btree_map::OccupiedEntry<'a, K, V>),
}
impl<'a, K: Ord, V> OccupiedEntry<'a, K, V> {
    #[inline(always)]
    pub fn into_mut(self) -> &'a mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(idx).expect("Out of bounds access").1,
            Self::Large(e) => e.into_mut(),
        }
    }
    #[inline]
    pub fn get_mut(&mut self) -> &mut V {
        match self {
            Self::Small { map, idx } => &mut map.get_mut(*idx).expect("Out of bounds access").1,
            Self::Large(e) => e.get_mut(),
        }
    }
    #[inline]
    pub fn insert(&mut self, value: V) -> V { std::mem::replace(self.get_mut(), value) }
}
impl<'a, K: Ord, V> VacantEntry<'a, K, V> {
    #[inline(always)]
    pub fn insert(self, value: V) -> &'a mut V { self.insert_entry(value).into_mut() }
    #[inline(always)]
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Small { map, idx, key } => { map.insert(idx, (key, value)); OccupiedEntry::Small { map, idx } }
            Self::Large(e) => OccupiedEntry::Large(e.insert_entry(value)),
        }
    }
}
impl<K: Ord, V> L1Map<K, V> {
    pub fn len(&self) -> usize { match self { Self::Small(d) => d.len(), Self::Large(m) => m.len() } }
    #[inline]
    fn demote(&mut self) {
        if let Self::Large(t) = self && t.len() < 32 {
            *self = Self::Small(std::mem::take(t).into_iter().collect());
        }
    }
    #[inline]
    pub fn entry(&mut self, key: K) -> Entry<'_, K, V> {
        self.demote();
        let position = if let Self::Small(rows) = self {
            let p = rows.binary_search_by(|(k, _)| k.cmp(&key));
            if p.is_err() && rows.len() >= 64 {
                *self = Self::Large(std::mem::take(rows).into_iter().collect());
            }
            Some(p)
        } else { None };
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
            Entry::Vacant(e) => { e.insert(v); None }
        }
    }
    #[inline(never)]
    pub fn pop_first(&mut self) -> Option<(K, V)> {
        let r = match self { Self::Small(d) => d.pop_front(), Self::Large(m) => m.pop_first() };
        self.demote();
        r
    }
}
