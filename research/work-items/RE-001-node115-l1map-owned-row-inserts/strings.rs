// MIT. Owned byte strings as key or value, node #115.
#![allow(dead_code)]
#[path = "../RE-001-node115-l1map-payload-inserts/entry.rs"]
mod l1_map;
use l1_map::L1Map;

#[cfg(any(key, tag))]
type K = String;
#[cfg(key)]
type V = (u64, u64, std::num::NonZeroU32, [u32; 3]);
#[cfg(tag)]
#[derive(Debug, PartialEq, Eq)]
pub enum Tag {
    A, B, C, D, E, F, G,
}
#[cfg(tag)]
type V = Tag;
#[cfg(value)]
type K = [u8; 20];
#[cfg(value)]
type V = String;

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
    map.insert(key, value)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(key)]
    fn pair(i: u8) -> (K, V) {
        ("x".repeat(i.into()), (i.into(), 0, (1 + u32::from(i)).try_into().unwrap(), [0; 3]))
    }
    #[cfg(tag)]
    fn pair(i: u8) -> (K, V) {
        let tags = [Tag::A, Tag::B, Tag::C, Tag::D, Tag::E, Tag::F, Tag::G];
        ("x".repeat(i.into()), tags.into_iter().nth(usize::from(i) % 7).unwrap())
    }

    #[cfg(value)]
    fn pair(i: u8) -> (K, V) {
        ([i; 20], "x".repeat(i.into()))
    }

    #[test]
    fn full_ring_with_empty_string() {
        let mut map = L1Map::Small(Default::default());
        for i in (0..64).rev() {
            let (k, v) = pair(i);
            assert_eq!(add(&mut map, k, v), None);
        }
        assert_eq!(add(&mut map, pair(0).0, pair(63).1), Some(pair(0).1));
        let L1Map::Small(ref q) = map else { panic!() };
        assert!(q.iter().map(|p| &p.0).is_sorted());
        assert_eq!(add(&mut map, pair(64).0, pair(0).1), None);
        assert!(matches!(map, L1Map::Large(_)));
        assert_eq!(add(&mut map, pair(0).0, pair(0).1), Some(pair(63).1));
    }

    #[test]
    fn demote_or_replace() {
        for n in [31, 32] {
            let mut map = L1Map::Large((0..n).map(pair).collect());
            assert_eq!(add(&mut map, pair(1).0, pair(255).1), Some(pair(1).1));
            assert_eq!(matches!(map, L1Map::Small(_)), n < 32);
            assert_eq!(add(&mut map, pair(1).0, pair(0).1), Some(pair(255).1));
        }
    }
}
