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
