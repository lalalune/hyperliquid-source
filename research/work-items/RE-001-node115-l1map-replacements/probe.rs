//! RE-001 #3906. Replace an existing value, or insert at a vacant entry.
#![forbid(unsafe_code)]

use node115_base::l1_map::{Entry, L1Map, OccupiedEntry};
use std::collections::VecDeque;
use std::hint::black_box;

// Index the occupied row before taking a mutable borrow. A missing row
// reports the read location. The vacant case checks the inserted slot.
fn row<K, V>(map: &VecDeque<(K, V)>, idx: usize) -> &V {
    &map[idx].1
}

fn row_mut<K, V>(map: &mut VecDeque<(K, V)>, idx: usize) -> &mut V {
    &mut map[idx].1
}

#[inline(always)]
fn previous<'a, K: Ord, V>(entry: &'a OccupiedEntry<'_, K, V>) -> &'a V {
    match entry {
        OccupiedEntry::Small { map, idx } => row(map, *idx),
        OccupiedEntry::Large(item) => item.get(),
    }
}

#[inline(always)]
fn slot<K: Ord, V>(entry: OccupiedEntry<'_, K, V>) -> &mut V {
    match entry {
        OccupiedEntry::Small { map, idx } => row_mut(map, idx),
        OccupiedEntry::Large(item) => item.into_mut(),
    }
}

#[inline(never)]
pub fn replace<K: Ord, V: Copy>(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
    match map.entry(key) {
        Entry::Occupied(entry) => {
            let old = *previous(&entry);
            *slot(entry) = value;
            Some(old)
        }
        Entry::Vacant(entry) => {
            entry.insert(value);
            None
        }
    }
}

#[cfg(signed_values)]
type Value = i64;
#[cfg(unsigned_values)]
type Value = u64;

#[cfg(thin)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    #[cfg(thin)]
    {
        black_box(L1Map::<u64, Value>::remove as *const ());
        black_box(std::collections::BTreeMap::<u64, Value>::remove::<u64> as *const ());
    }
    black_box(L1Map::<u64, Value>::insert as *const ());
    black_box(L1Map::<u64, Value>::entry as *const ());
    black_box(replace::<u64, Value> as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_ring_replaces_without_growing_and_inserts_in_order() {
        let mut rows: VecDeque<(u64, Value)> = VecDeque::with_capacity(8);
        for i in 0..8 {
            rows.push_back((i, Value::MIN));
        }
        for _ in 0..5 {
            rows.pop_front();
        }
        rows.push_back((9, Value::MAX));
        assert!(!rows.as_slices().1.is_empty());
        let mut map = L1Map::Small(rows);
        assert_eq!(replace(&mut map, 9, Value::MIN), Some(Value::MAX));
        assert_eq!(map.len(), 4);
        assert_eq!(replace(&mut map, 8, Value::MAX), None);
        assert_eq!(map.get(&8), Some(&Value::MAX));
        assert_eq!(map.get(&9), Some(&Value::MIN));
        assert_eq!(map.len(), 5);
    }

    #[test]
    fn promotion_and_occupied_tree() {
        let mut map: L1Map<u64, Value> = L1Map::new();
        for k in 0..64 {
            assert_eq!(replace(&mut map, k, Value::MIN), None);
        }
        assert_eq!(replace(&mut map, 42, Value::MAX), Some(Value::MIN));
        assert!(!map.is_large());
        assert_eq!(replace(&mut map, 64, Value::MAX), None);
        assert!(map.is_large());
        assert_eq!(replace(&mut map, 42, Value::MIN), Some(Value::MAX));
        assert_eq!(map.get(&42), Some(&Value::MIN));
        assert_eq!(map.len(), 65);
    }

    #[test]
    #[should_panic(expected = "Out of bounds access")]
    fn invalid_occupied_slot() {
        let mut rows: VecDeque<(u64, Value)> = VecDeque::new();
        previous(&OccupiedEntry::Small {
            map: &mut rows,
            idx: 0,
        });
    }
}
