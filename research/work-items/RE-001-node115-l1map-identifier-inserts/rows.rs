// MIT. Layout witnesses for the two set insertions in node #115.
#![allow(dead_code)]
#[path = "../RE-001-node115-l1map-payload-inserts/entry.rs"]
mod l1_map;
use l1_map::L1Map;

#[cfg(vote)]
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct Voter([u8; 32]);

#[cfg(identifier)]
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub struct LongId([u8; 32]);

#[cfg(vote)]
type Key = Voter;
#[cfg(identifier)]
type Key = LongId;

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<Key, ()>, key: Key) -> Option<()> {
    map.insert(key, ())
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> Key {
        let mut bytes = [0; 32];
        bytes[31] = n;
        bytes.into()
    }

    impl From<[u8; 32]> for Key {
        fn from(bytes: [u8; 32]) -> Self {
            Self(bytes)
        }
    }

    #[test]
    fn full_ring() {
        let mut rows = L1Map::Small(Default::default());
        for n in (1..=64).rev() {
            assert_eq!(add(&mut rows, key(n)), None);
        }
        assert_eq!(add(&mut rows, key(64)), Some(()));
        let L1Map::Small(q) = &rows else { panic!() };
        assert_eq!(q.len(), 64);
        assert!(q.iter().map(|p| &p.0).is_sorted());
        assert_eq!(add(&mut rows, key(0)), None);
        assert_eq!(add(&mut rows, key(0)), Some(()));
        let L1Map::Large(tree) = rows else { panic!() };
        assert_eq!(tree.len(), 65);
    }

    #[test]
    fn tree_threshold() {
        for n in [0, 31, 32] {
            let mut rows = L1Map::Large((0..n).map(|i| (key(i), ())).collect());
            assert_eq!(add(&mut rows, key(n)), None);
            assert_eq!(matches!(rows, L1Map::Small(_)), n < 32);
            assert_eq!(add(&mut rows, key(n)), Some(()));
        }
    }

    #[test]
    fn byte_order() {
        let mut a = [0; 32];
        a[0] = 1;
        let mut rows = L1Map::Small(Default::default());
        assert_eq!(add(&mut rows, a.into()), None);
        assert_eq!(add(&mut rows, key(255)), None);
        let L1Map::Small(q) = rows else { panic!() };
        assert!(q[0].0 == key(255) && q[1].0 == a.into());
    }
}
