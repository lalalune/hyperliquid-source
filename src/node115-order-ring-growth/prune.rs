//! Flat and tree continuations of the level ring loop at 0x518e870.
use crate::Row;
use crate::append::AppendError;
use crate::consume::Threshold;
use crate::flat::{Key, Map, locate};
use crate::tree::{self, Tree};

fn row_key(bytes: [u8; 12]) -> Key {
    Key(
        u64::from_le_bytes(bytes[..8].try_into().unwrap()),
        u32::from_le_bytes(bytes[8..].try_into().unwrap()),
    )
}

fn remove_ready(map: &mut Map, key: Key) {
    let Ok(index) = locate(map, &key) else {
        return;
    };
    map.remove(index);
    prune_front(map, key);
}

fn prune_front(map: &mut Map, key: Key) {
    // 0x518ebbb..0x518ebc4 uses the same order as the tree.
    while let Some(&(front, _)) = map.front() {
        if front > key {
            break;
        }
        map.pop_front();
    }
}

/// Consume ready rows in physical ring order, including map misses.
/// Requires the sorted flat representation described by flat::locate.
/// Stops before the first unready row, even if later rows would pass.
pub fn drain(
    rows: &[Row],
    head: &mut usize,
    length: &mut usize,
    threshold: Threshold,
    map: &mut Map,
) -> Result<(), AppendError> {
    while let Some(bytes) = threshold.pop(rows, head, length)? {
        remove_ready(map, row_key(bytes));
    }
    Ok(())
}

#[test]
fn miss_then_hit_then_stop() {
    let mut rows = [[0; 32]; 4];
    rows[3][0] = 2;
    rows[0][0] = 3;
    rows[1][0] = 4;
    rows[1][16..20].copy_from_slice(&((1970u32 << 13) | 16).to_le_bytes());
    rows[1][20] = 1;
    let mut map = Map::from([(Key(1, 0), 7), (Key(3, 0), 0), (Key(4, 0), 8)]);
    let t = Threshold {
        limit: 0,
        offset: 0,
    };
    let (mut h, mut n) = (3, 4);
    drain(&rows, &mut h, &mut n, t, &mut map).unwrap();
    assert_eq!((h, n), (1, 2));
    assert_eq!(map, [(Key(4, 0), 8)]);
    h = 4;
    assert!(drain(&rows, &mut h, &mut n, t, &mut map).is_err());
    assert_eq!((h, n), (4, 2));
    assert_eq!(map, [(Key(4, 0), 8)]);
}

/// Logical storage variants at level offset 0x50.
pub enum Levels {
    Tree(Tree),
    Flat(Map),
}

impl Levels {
    fn expire(&mut self, key: Key) {
        let map = match self {
            Self::Tree(map) => map,
            Self::Flat(flat) => return remove_ready(flat, key),
        };
        let hit = tree::remove(map, &key).is_some();
        loop {
            // 0x4de0312 checks even a miss. 0x518e9ee repeats this
            // check after each front removal, before inspecting the next key.
            if map.len() < 32 {
                let mut flat: Map = collect_rows(core::mem::take(map).into_iter()).into();
                if hit {
                    prune_front(&mut flat, key);
                }
                *self = Self::Flat(flat);
                return;
            }
            if !hit || map.first_key_value().is_none_or(|(&front, _)| front > key) {
                return;
            }
            map.pop_first();
        }
    }

    /// A conversion takes effect immediately for the remaining ready rows.
    pub fn drain(
        &mut self,
        rows: &[Row],
        head: &mut usize,
        length: &mut usize,
        threshold: Threshold,
    ) -> Result<(), AppendError> {
        while let Some(bytes) = threshold.pop(rows, head, length)? {
            self.expire(row_key(bytes));
        }
        Ok(())
    }
}

#[inline(never)]
fn collect_rows(
    iter: alloc::collections::btree_map::IntoIter<Key, u64>,
) -> alloc::vec::Vec<(Key, u64)> {
    iter.collect()
}

#[test]
fn crossing_then_flat_hit_on_wrapped_ring() {
    let mut levels = Levels::Tree((0..34).map(|i| (Key(i, 0), i)).collect());
    let mut rows = [[0; 32]; 3];
    rows[2][0] = 2;
    rows[0][0] = 5;
    rows[1][16..20].copy_from_slice(&((1970u32 << 13) | 16).to_le_bytes());
    rows[1][20] = 1;
    let mut head = 2;
    let mut length = 3;
    let t = Threshold {
        limit: 0,
        offset: 0,
    };
    levels.drain(&rows, &mut head, &mut length, t).unwrap();
    assert_eq!((head, length), (1, 1));
    let Levels::Flat(map) = levels else { panic!() };
    assert_eq!(map.capacity(), 31);
    assert_eq!(map.len(), 28);
    assert_eq!(map.front(), Some(&(Key(6, 0), 6)));
}

impl Levels {
    /// Insert or replace at 0x4dbe910. Flat keys must be unique and sorted.
    /// The old payload is returned even when it is zero.
    #[inline(never)]
    pub fn insert(&mut self, key: Key, value: u64) -> Option<u64> {
        if let Self::Tree(tree) = self {
            if tree.len() >= 32 {
                return tree.insert(key, value);
            }
            *self = Self::Flat(collect_rows(core::mem::take(tree).into_iter()).into());
        }
        let Self::Flat(rows) = self else {
            unreachable!()
        };
        match locate(rows, &key) {
            Ok(i) => Some(core::mem::replace(&mut rows[i].1, value)),
            Err(i) if rows.len() < 64 => {
                rows.insert(i, (key, value));
                None
            }
            Err(_) => {
                let mut tree: Tree = core::mem::take(rows).into_iter().collect();
                let old = tree.insert(key, value);
                *self = Self::Tree(tree);
                old
            }
        }
    }
}

#[test]
fn promotion_requires_a_new_key() {
    let mut levels = Levels::Flat(Map::new());
    for i in 0..64 {
        assert_eq!(levels.insert(Key(i, 0), i), None);
    }
    assert_eq!(levels.insert(Key(0, 0), 77), Some(0));
    assert!(matches!(levels, Levels::Flat(_)));
    assert_eq!(levels.insert(Key(64, 0), 0), None);
    assert_eq!(levels.insert(Key(0, 0), 8), Some(77));
    assert!(matches!(levels, Levels::Tree(_)));
    levels.expire(Key(33, 0));
    let Levels::Flat(rows) = levels else { panic!() };
    assert_eq!(rows.len(), 31);
    assert_eq!(rows.front(), Some(&(Key(34, 0), 34)));
}
