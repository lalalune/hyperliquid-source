#![forbid(unsafe_code)]
//! Mutable token iteration in the #115 reward writer at 0x3c180f3.
use std::collections::{btree_map, vec_deque};

#[derive(Default, Debug)]
#[repr(C)]
/// Projection of a reward cell. The writer reads pending at +8 and adds to claimed at +16.
pub struct TokenRewards {
    first_word: u64,
    pub pending: u64,
    pub claimed: u64,
    other: [u64; 3],
}

/// Two alternative views of the ledger. Only the value can be mutated.
pub enum RewardsMut<'a> {
    Deque(vec_deque::IterMut<'a, (u64, TokenRewards)>),
    Tree(btree_map::IterMut<'a, u64, TokenRewards>),
}

impl<'a> Iterator for RewardsMut<'a> {
    type Item = (&'a u64, &'a mut TokenRewards);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Deque(d) => d.next().map(|(key, value)| (&*key, value)),
            Self::Tree(t) => t.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{offset_of, size_of};

    #[test]
    fn writer_layout() {
        assert_eq!(size_of::<RewardsMut<'_>>(), 72);
        assert_eq!(size_of::<(u64, TokenRewards)>(), 56);
        assert_eq!(size_of::<TokenRewards>(), 48);
        assert_eq!(offset_of!(TokenRewards, pending), 8);
        assert_eq!(offset_of!(TokenRewards, claimed), 16);
    }

    fn row(key: u64) -> (u64, TokenRewards) {
        (
            key,
            TokenRewards {
                pending: key + 1,
                claimed: key * 2,
                ..Default::default()
            },
        )
    }

    fn drain(mut rows: RewardsMut<'_>, keys: impl Iterator<Item = u64>) {
        for expected in keys {
            let (&key, cell) = rows.next().unwrap();
            assert_eq!(key, expected);
            assert_eq!(cell.pending, key + 1);
            cell.claimed += std::mem::take(&mut cell.pending);
        }
        assert!(rows.next().is_none());
        assert!(rows.next().is_none());
    }

    #[test]
    fn deque_changes_span_without_revisiting_rows() {
        let mut rows = VecDeque::with_capacity(8);
        drain(RewardsMut::Deque(rows.iter_mut()), std::iter::empty());
        let cap = rows.capacity() as u64;
        rows.extend((0..cap).map(row));
        for k in cap..cap + 3 {
            rows.pop_front();
            rows.push_back(row(k));
        }
        assert!(!rows.as_slices().1.is_empty());
        drain(RewardsMut::Deque(rows.iter_mut()), 3..cap + 3);
        for (key, cell) in rows {
            assert_eq!((cell.pending, cell.claimed), (0, key * 3 + 1));
        }
    }

    #[test]
    fn tree_visits_internal_keys_and_leaves_in_order() {
        for count in [0, 1, 11, 12, 256] {
            let mut rows: BTreeMap<_, _> = (0..count).rev().map(row).collect();
            drain(RewardsMut::Tree(rows.iter_mut()), 0..count);
            for (key, cell) in rows {
                assert_eq!((cell.pending, cell.claimed), (0, key * 3 + 1));
            }
        }
    }
}
