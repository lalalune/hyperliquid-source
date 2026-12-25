// MIT. Layout witnesses for three #115 L1Map inserts with 20-byte keys.
// The map is the MIT module of RE-001-node115-foundation-l1map-insert-inlined, unchanged.
#![allow(dead_code)]
#[path = "../RE-001-node115-foundation-l1map-insert-inlined/src/l1_map/mod.rs"]
mod l1_map;
use l1_map::L1Map;

/// 20 bytes compared with memcmp, as at 0x57f8090, 0x57f4490 and 0x57fb310.
pub type Key = [u8; 20];

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Pair<A, B>(pub A, pub B);

/// 0x4dda030: the row layout of from_iter 0x51637e0 and 0x5b850a0.
#[cfg(pow)]
pub type Value = Pair<Option<u64>, [u64; 11]>;
/// 0x4dd4f80: the row layout of from_iter 0x516f510 and 0x5ba6390.
#[cfg(w9)]
pub type Value = [u64; 9];
/// 0x4ddab60: the row layout of from_iter 0x516c2c0 and 0x5b85bb0.
#[cfg(onz)]
pub type Value = Option<std::num::NonZeroU64>;

/// Control for 0x4dd8960 (not matched): the 36-byte witness of RE-001-node115-foundation-map-transitions.
#[cfg(s36)]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Value(pub [u32; 3], pub bool, pub [u8; 23]);

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<Key, Value>, k: Key, v: Value) -> Option<Value> {
    map.insert(k, v)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn key(last: u8) -> Key {
        let mut k = Key::default();
        k[19] = last;
        k
    }

    fn value(n: u64) -> Value {
        #[cfg(pow)]
        return Pair(Some(n), [n; 11]);
        #[cfg(w9)]
        return [n; 9];
        #[cfg(onz)]
        return std::num::NonZeroU64::new(n + 1);
        #[cfg(s36)]
        return Value([n as u32; 3], n % 2 == 1, [n as u8; 23]);
    }

    #[test]
    fn replace_at_limit_then_promote() {
        let ring: VecDeque<_> = (0..64).map(|i| (key(i), value(0))).collect();
        let mut map = L1Map::Small(ring);
        assert_eq!(add(&mut map, key(63), value(7)), Some(value(0)));
        assert!(matches!(&map, L1Map::Small(q) if q.len() == 64));
        assert_eq!(add(&mut map, key(64), value(1)), None);
        assert!(matches!(&map, L1Map::Large(t) if t.len() == 65));
        assert_eq!(add(&mut map, key(63), value(2)), Some(value(7)));
    }

    #[test]
    fn demote_below_32() {
        for n in [31, 32] {
            let tree: BTreeMap<_, _> = (0..n).map(|i| (key(i), value(3))).collect();
            let mut map = L1Map::Large(tree);
            assert_eq!(add(&mut map, key(0), value(4)), Some(value(3)));
            assert_eq!(matches!(map, L1Map::Small(_)), n == 31);
        }
    }

    #[test]
    fn ordered_insert_into_wrapped_ring() {
        let mut q = VecDeque::with_capacity(8);
        for i in 0..7 {
            q.push_back((key(i), value(0)));
        }
        q.drain(..5);
        for i in [8, 10] {
            q.push_back((key(i), value(0)));
        }
        assert!(!q.as_slices().1.is_empty());
        let mut map = L1Map::Small(q);
        assert_eq!(add(&mut map, key(7), value(5)), None);
        let L1Map::Small(q) = map else { panic!() };
        assert!(q.iter().map(|r| r.0).eq([5, 6, 7, 8, 10].map(key)));
    }
}
