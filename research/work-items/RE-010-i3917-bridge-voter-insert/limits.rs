
#[cfg(test)]
mod digest_tests {
    use super::L1Map;
    use std::collections::{BTreeMap, VecDeque};

    fn row(n: u8) -> ([u8; 32], ()) {
        let mut key = [0; 32];
        key[31] = n;
        (key, ())
    }

    #[test]
    fn demotion_and_last_byte() {
        for n in [0, 1, 31, 32, 33] {
            let mut m = L1Map::Large((0..n).map(row).collect::<BTreeMap<_, _>>());
            assert_eq!(m.insert(row(0).0, ()), (n != 0).then_some(()));
            assert_eq!(matches!(m, L1Map::Small(_)), n < 32);
            assert_eq!(m.insert(row(255).0, ()), None);
            assert_eq!(m.insert(row(255).0, ()), Some(()));
        }
    }

    #[test]
    fn full_ring_hit_then_miss() {
        let mut ring = VecDeque::with_capacity(64);
        ring.extend((0..64).map(row));
        for k in 64..96 {
            ring.pop_front();
            ring.push_back(row(k));
        }
        assert!(!ring.as_slices().1.is_empty());
        let mut m = L1Map::Small(ring);
        for n in [32, 63, 64, 95] {
            assert_eq!(m.insert(row(n).0, ()), Some(()));
            assert!(matches!(m, L1Map::Small(_)));
        }
        assert_eq!(m.insert(row(31).0, ()), None);
        let L1Map::Large(tree) = m else { panic!("missing promotion") };
        assert!(tree.into_iter().eq((31..96).map(row)));
    }
}
