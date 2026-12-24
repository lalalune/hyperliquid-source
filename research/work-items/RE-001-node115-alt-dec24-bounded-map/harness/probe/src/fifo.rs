//! A map with a bound on its number of keys. The ring records the order in which keys were first added; the map
//! holds the values. Beyond the bound the oldest key leaves.
use crate::l1_map::{Entry, L1Map};
use std::collections::VecDeque;

pub struct BoundedMap<K, V> {
    order: VecDeque<K>,
    map: L1Map<K, V>,
    limit: usize,
}

impl<K: Ord + Clone, V> BoundedMap<K, V> {
    /// A known key gets the new value and keeps its place in the order.
    pub fn insert(&mut self, key: K, value: V) {
        match self.map.entry(key.clone()) {
            Entry::Occupied(entry) => {
                entry.insert(value);
            }
            Entry::Vacant(entry) => {
                entry.insert(value);
                self.order.push_back(key);
            }
        }
        self.evict();
    }

    fn evict(&mut self) {
        while self.order.len() > self.limit {
            let Some(oldest) = self.order.pop_front() else { break };
            self.map.remove(&oldest);
        }
    }
}
