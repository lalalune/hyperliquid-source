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
        match self {
            AdaptiveMap::Large(map) if map.len() < 32 => {
                let entries: Vec<(K, V)> = std::mem::take(map).into_iter().collect();
                *self = AdaptiveMap::Small(entries.into());
            }
            _ => {}
        }
        if let AdaptiveMap::Small(deque) = self {
            match deque.binary_search_by(|(k, _)| k.cmp(&key)) {
                Err(_) if deque.len() >= 64 => {
                    *self = AdaptiveMap::Large(std::mem::take(deque).into_iter().collect());
                }
                Ok(i) => return Some(std::mem::replace(&mut deque[i].1, value)),
                Err(i) => {
                    deque.insert(i, (key, value));
                    return None;
                }
            }
        }
        match self {
            AdaptiveMap::Large(map) => map.insert(key, value),
            AdaptiveMap::Small(_) => unreachable!(),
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
