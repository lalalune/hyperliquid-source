//! MIT. Node #115 0x3ce0ac0 layout witness.
#![allow(dead_code)]
#[cfg_attr(control, path = "../RE-001-node115-l1map-payload-inserts/entry.rs")]
#[cfg_attr(not(control), path = "entry.rs")]
mod l1_map;

use l1_map::L1Map;
use std::num::NonZeroU32;

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Key([u8; 20], u64);

type Value = (NonZeroU32, u32, u32);

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<Key, Value>, key: Key, value: Value) -> Option<Value> {
    map.insert(key, value)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn v(x: u32) -> Value {
        (NonZeroU32::new(x).unwrap(), x + 1, x + 2)
    }

    #[test]
    fn layout_and_order() {
        assert_eq!(std::mem::offset_of!(Key, 0), 8);
        assert_eq!(std::mem::offset_of!(Key, 1), 0);
        assert_eq!(size_of::<(Key, Value)>(), 48);
        assert_eq!(size_of::<Option<Value>>(), 12);
        let mut m = L1Map::Small(VecDeque::new());
        for (i, w) in [(2, 0), (1, u64::MAX), (1, 0)] {
            assert_eq!(add(&mut m, Key([i; 20], w), v(1)), None);
        }
        assert_eq!(add(&mut m, Key([1; 20], u64::MAX), v(2)), Some(v(1)));
        let L1Map::Small(rows) = m else { panic!() };
        assert_eq!(rows.len(), 3);
        assert!(rows[0].0 < rows[1].0 && rows[1].0 < rows[2].0);
        assert_eq!(rows[1].1, v(2));
    }

    #[test]
    fn wrapped_ring_promotes_only_on_miss() {
        let mut rows = VecDeque::with_capacity(64);
        for w in (0..64).rev() {
            rows.push_front((Key([0; 20], w), v(3)));
        }
        rows.pop_front();
        rows.push_back((Key([0; 20], 64), v(3)));
        assert!(!rows.as_slices().1.is_empty());
        let mut m = L1Map::Small(rows);
        assert_eq!(add(&mut m, Key([0; 20], 40), v(4)), Some(v(3)));
        assert!(matches!(m, L1Map::Small(_)));
        assert_eq!(add(&mut m, Key([0; 20], 0), v(5)), None);
        assert!(matches!(&m, L1Map::Large(t) if t.len() == 65));
        assert_eq!(add(&mut m, Key([0; 20], 40), v(6)), Some(v(4)));
    }

    #[test]
    fn demotion_before_lookup() {
        for n in [31, 32] {
            let tree: BTreeMap<_, _> = (0..n).map(|i| (Key([1; 20], i), v(1))).collect();
            let mut m = L1Map::Large(tree);
            assert_eq!(add(&mut m, Key([1; 20], 0), v(2)), Some(v(1)));
            assert_eq!(matches!(m, L1Map::Small(_)), n == 31);
        }
    }
}
