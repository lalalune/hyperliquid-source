//! Borrow the two storage forms consumed at #115 image VA 0x5acbae0.
//! The scalar is carried through storage but never interpreted here.
use std::collections::{btree_map, vec_deque};

pub type Key = [u8; 4];
pub type Value = (u64, bool);

/// Input is already normalized. The ring may cross its allocation boundary.
pub enum Rows<'a> {
    Ring(vec_deque::Iter<'a, (Key, Value)>),
    Tree(btree_map::Iter<'a, Key, Value>),
}

impl<'a> Iterator for Rows<'a> {
    type Item = (&'a Key, &'a Value);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Ring(it) => it.next().map(|(key, value)| (key, value)),
            Self::Tree(it) => it.next(),
        }
    }
}

/// Materialize the temporary vector before the caller checks its destination.
pub fn selected(rows: Rows<'_>) -> Vec<Key> {
    rows.filter(|(_, value)| value.1)
        .map(|(key, _)| *key)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn every_ring_split_and_flag_pattern() {
        for split in 0..8 {
            for mask in 0u16..256 {
                let mut ring = VecDeque::with_capacity(8);
                for _ in 0..split {
                    ring.push_back(([0xff; 4], (0, true)));
                }
                for i in 0..8 {
                    if i < split {
                        ring.pop_front();
                    }
                    ring.push_back(([i as u8, 1, 2, 3], (u64::MAX, mask & (1 << i) != 0)));
                }
                assert_eq!(ring.as_slices().1.len(), split);
                let keys = selected(Rows::Ring(ring.iter()));
                let expected: Vec<_> = (0..8)
                    .filter(|i| mask & (1 << i) != 0)
                    .map(|i| [i, 1, 2, 3])
                    .collect();
                assert_eq!(keys, expected);
                assert_eq!(
                    keys.capacity(),
                    match mask.count_ones() {
                        0 => 0,
                        1..=4 => 4,
                        _ => 8,
                    }
                );
            }
        }
    }

    #[test]
    fn tree_crosses_nodes_and_reserves_only_for_matches() {
        for count in [0, 1, 4, 5, 8, 9, 16, 17, 64, 65, 257] {
            let tree: BTreeMap<_, _> = (0u32..600)
                .rev()
                .map(|i| (i.to_be_bytes(), (u64::from(i), i % 2 == 1 && i < count * 2)))
                .collect();
            let keys = selected(Rows::Tree(tree.iter()));
            assert_eq!(keys.len(), count as usize);
            for (index, key) in keys.iter().enumerate() {
                assert_eq!(*key, (index as u32 * 2 + 1).to_be_bytes());
            }
            let capacity = if count == 0 {
                0
            } else {
                count.max(4).next_power_of_two()
            };
            assert_eq!(keys.capacity(), capacity as usize);
        }
    }
}
