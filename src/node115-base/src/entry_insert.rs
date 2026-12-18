//! Replacement entry operation observed at #115 ELF VA 0x2421010.
use crate::l1_map::{Entry, OccupiedEntry};

impl<'a, K: Ord, V> Entry<'a, K, V> {
    /// Set the value and return its occupied entry (#115 `0x2421010`).
    /// On a hit, the previous value is dropped after its replacement is stored.
    pub fn insert_entry(self, value: V) -> OccupiedEntry<'a, K, V> {
        match self {
            Self::Occupied(mut entry) => {
                entry.insert(value);
                entry
            }
            Self::Vacant(entry) => entry.insert_entry(value),
        }
    }

}
