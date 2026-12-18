// MIT. #115 L1Map with a 20-byte key and an owned tree payload.
#![allow(dead_code)]
#[path = "../RE-001-node115-l1map-payload-inserts/entry.rs"]
mod l1_map;
use l1_map::L1Map;
type K = [u8; 20];
type V = std::collections::BTreeSet<u64>;

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<K, V>, key: K, value: V) -> Option<V> {
    map.insert(key, value)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

// Retain an inner iterator consumer and the drop path in the comparison crate.
#[unsafe(no_mangle)]
pub fn inner_step(i: &mut <V as IntoIterator>::IntoIter) -> Option<u64> {
    i.next()
}

#[unsafe(no_mangle)]
pub fn consume(value: V) {
    drop(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promote_on_miss() {
        let mut map = L1Map::Small(Default::default());
        for n in (0..64).rev() {
            assert_eq!(add(&mut map, [n; 20], V::from([n as u64])), None);
        }
        assert_eq!(add(&mut map, [0; 20], V::new()), Some(V::from([0])));
        assert!(matches!(map, L1Map::Small(_)));
        assert_eq!(add(&mut map, [64; 20], V::from([64])), None);
        let L1Map::Large(ref tree) = map else { panic!() };
        assert_eq!(tree.len(), 65);
        assert_eq!(add(&mut map, [0; 20], V::new()), Some(V::new()));
        assert_eq!(add(&mut map, [64; 20], V::new()), Some(V::from([64])));
    }

    #[test]
    fn demotion_preserves_old_value() {
        for n in [31, 32] {
            let mut map = L1Map::Large((0..n).map(|i| ([i; 20], V::from([i as u64]))).collect());
            let many: V = (0..100).collect();
            assert_eq!(add(&mut map, [1; 20], many.clone()), Some(V::from([1])));
            assert_eq!(matches!(map, L1Map::Small(_)), n == 31);
            assert_eq!(add(&mut map, [1; 20], V::new()), Some(many));
        }
    }

    #[test]
    fn last_byte_counts() {
        let mut map = L1Map::Small(Default::default());
        let mut k = [0; 20];
        for n in [255, 1, 0] {
            k[19] = n;
            assert_eq!(add(&mut map, k, V::new()), None);
        }
        let L1Map::Small(ring) = map else { panic!() };
        assert!(ring.iter().map(|(k, _)| k[19]).eq([0, 1, 255]));
    }
}
