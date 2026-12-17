//! Adaptive small map. Node #115 0x3cded00 is the AdaptiveMap<u8, Site>::insert
//! instance used by the checked-arithmetic event recorder (crate::overflow_event).
//!
//! Observed in the target: a VecDeque<(K, V)> while small that becomes a
//! BTreeMap<K, V> when a new key arrives at 64 entries, and returns to a deque
//! when the map is below 32 entries at the next insert.

use std::collections::{BTreeMap, VecDeque};

pub enum AdaptiveMap<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> AdaptiveMap<K, V> {
    pub const fn new() -> Self {
        AdaptiveMap::Small(VecDeque::new())
    }


    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let AdaptiveMap::Large(map) = self
            && map.len() < 32
        {
            *self = AdaptiveMap::Small(std::mem::take(map).into_iter().collect());
        }
        if let AdaptiveMap::Small(deque) = self {
            let pos = deque.iter().position(|(k, _)| *k == key);
            if pos.is_none() && deque.len() >= 64 {
                *self = AdaptiveMap::Large(std::mem::take(deque).into_iter().collect());
            } else {
                return match pos {
                    Some(i) => Some(std::mem::replace(&mut deque[i].1, value)),
                    None => {
                        deque.push_back((key, value));
                        None
                    }
                };
            }
        }
        match self {
            AdaptiveMap::Large(map) => map.insert(key, value),
            AdaptiveMap::Small(_) => unreachable!(),
        }
    }

    pub fn get(&self, key: &K) -> Option<&V> {
        match self {
            AdaptiveMap::Small(deque) => deque.iter().find(|(k, _)| k == key).map(|(_, v)| v),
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
