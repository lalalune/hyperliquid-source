//! Flat level map reached from the order ring via 0x4de037b.
use alloc::collections::VecDeque;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Key(pub u64, pub u32);

pub type Map = VecDeque<(Key, u64)>;

/// Logical index or insertion point. Requires unique keys sorted by
/// descending second field, then ascending first field (both unsigned).
#[inline(never)]
pub fn locate(map: &Map, key: &Key) -> Result<usize, usize> {
    map.binary_search_by(|(candidate, _)| {
        let Key(first, second) = *key;
        let primary = second.cmp(&candidate.1);
        let tie = candidate.0.cmp(&first);
        if primary.is_eq() { tie } else { primary }
    })
}

#[test]
fn split_search() {
    let mut map = Map::with_capacity(4);
    map.push_back((Key(0, 1), 7));
    map.push_front((Key(u64::MAX, 2), 8));
    map.push_front((Key(0, 2), 9));
    assert_eq!(map.as_slices().1.len(), 1);
    assert_eq!(locate(&map, &Key(1, 2)), Err(1));
    assert_eq!(locate(&map, &Key(0, 1)), Ok(2));
    assert_eq!(locate(&map, &Key(0, u32::MAX)), Err(0));
    assert_eq!(locate(&map, &Key(0, 0)), Err(3));
}

/// First logical position strictly after the composite key, including
/// when the partition falls exactly at the physical wrap.
#[inline(never)]
pub fn after(map: &Map, key: &Key) -> usize {
    map.partition_point(|(candidate, _)| candidate <= key)
}

impl crate::prune::Levels {
    /// Stack arguments for kind one after level maintenance and before
    /// tracking the new result. A missing successor forwards both cache
    /// words verbatim, even when the tag is zero.
    pub fn insert_input(&self, key: Key, cached: (u64, u64)) -> (u64, u64) {
        use core::ops::Bound::{Excluded, Unbounded};
        let successor = match self {
            Self::Flat(rows) => rows.get(after(rows, &key)).map(|row| row.1),
            Self::Tree(rows) => rows
                .range((Excluded(key), Unbounded))
                .next()
                .map(|(_, &v)| v),
        };
        successor.map_or(cached, |value| (1, value))
    }
}

#[test]
fn skip_exact_and_keep_zero() {
    use crate::prune::Levels;
    let rows = [(Key(7, 2), 8), (Key(8, 2), 0), (Key(0, 1), 6)];
    for levels in [Levels::Flat(rows.into()), Levels::Tree(rows.into())] {
        let cached = (0, 99);
        assert_eq!(levels.insert_input(Key(7, 2), cached), (1, 0));
        assert_eq!(levels.insert_input(Key(u64::MAX, 2), cached), (1, 6));
        assert_eq!(levels.insert_input(Key(0, 1), cached), cached);
    }
}
