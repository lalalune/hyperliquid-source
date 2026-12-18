//! MIT. Priority index insertion witness for node #115 at 0x4dbe910.
#[path = "entry.rs"]
mod l1_map;
use l1_map::L1Map;
use std::cmp::Reverse;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Key(Reverse<u32>, u64);

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<Key, usize>, key: Key, slot: usize) -> Option<usize> {
    map.insert(key, slot)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn priority_before_identifier() {
        assert_eq!(std::mem::offset_of!(Key, 1), 0);
        assert_eq!(std::mem::offset_of!(Key, 0), 8);
        assert_eq!(std::mem::size_of::<(Key, usize)>(), 24);
        let mut map = L1Map::Small(VecDeque::new());
        let high = Key(Reverse(u32::MAX), u64::MAX);
        let tied = Key(Reverse(u32::MAX), 0);
        let low = Key(Reverse(0), 0);
        for k in [low, high, tied] {
            assert_eq!(add(&mut map, k, usize::MAX), None);
        }
        assert_eq!(add(&mut map, high, 0), Some(usize::MAX));
        let L1Map::Small(q) = map else { panic!() };
        assert_eq!(q, [(tied, usize::MAX), (high, 0), (low, usize::MAX)]);
    }

    #[test]
    fn wrapped_hit_then_promotion_on_miss() {
        let key = |i| Key(Reverse(1), i);
        let mut q = VecDeque::with_capacity(64);
        for i in 0..14 {
            q.push_back((key(i as u64), i));
            q.pop_front();
        }
        q.extend((0..64).map(|i| (key(i), i as usize)));
        assert!(!q.as_slices().1.is_empty());
        let mut map = L1Map::Small(q);
        assert_eq!(add(&mut map, key(63), 70), Some(63));
        assert!(matches!(map, L1Map::Small(_)));
        assert_eq!(add(&mut map, key(64), 99), None);
        assert!(matches!(&map, L1Map::Large(t) if t.len() == 65));
        assert_eq!(add(&mut map, key(63), 71), Some(70));
        assert_eq!(add(&mut map, key(64), 100), Some(99));
    }

    #[test]
    fn demotion_precedes_occupied_lookup() {
        for len in [31, 32] {
            let mut map = L1Map::Large((0..len).map(|i| (Key(Reverse(i), 7), i as usize)).collect());
            assert_eq!(add(&mut map, Key(Reverse(0), 7), 8), Some(0));
            assert_eq!(matches!(map, L1Map::Small(_)), len == 31);
        }
    }
}
