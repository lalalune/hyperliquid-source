// Included after the model definitions for the separate system-allocator tests.
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};

    fn row(i: u64, generation: u64) -> (Input, Outcome) {
        let key = Input {
            data: Bytes::copy_from_slice(&(i / 3).to_be_bytes()),
            gas: i % 3,
        };
        let payload = [generation; 5];
        let value = match (i + generation) % 4 {
            0 => Outcome::Done {
                gas: generation,
                data: key.data.clone(),
            },
            1 => Outcome::Failed(payload),
            2 => Outcome::Refused(payload),
            _ => Outcome::Fatal(payload),
        };
        (key, value)
    }

    fn check(map: Map, expected: BTreeMap<Input, Outcome>) {
        let mut rows = map.into_iter();
        for (key, value) in expected {
            let (k, v) = rows.next().unwrap();
            assert!(k == key);
            match (v, value) {
                (Outcome::Done { gas: x, data: a }, Outcome::Done { gas: y, data: b }) => {
                    assert_eq!((x, a), (y, b));
                }
                (Outcome::Failed(x), Outcome::Failed(y))
                | (Outcome::Refused(x), Outcome::Refused(y))
                | (Outcome::Fatal(x), Outcome::Fatal(y)) => assert_eq!(x, y),
                _ => panic!("wrong outcome"),
            }
        }
        assert!(rows.next().is_none());
    }

    #[test]
    fn promotion_after_wrapped_ring_replacement() {
        assert_eq!(std::mem::size_of::<(Input, Outcome)>(), 88);
        let mut ring = VecDeque::with_capacity(64);
        ring.extend((0..64).map(|i| row(i, 0)));
        ring.drain(..24);
        ring.extend((64..88).map(|i| row(i, 0)));
        assert!(!ring.as_slices().1.is_empty());
        let mut map = Map::Small(ring);
        map.absorb(Map::Small([row(44, 1)].into()));
        assert!(matches!(&map, Map::Small(v) if v.len() == 64));
        map.absorb(Map::Small([row(88, 1)].into()));
        assert!(matches!(&map, Map::Large(v) if v.len() == 65));
        let mut expected: BTreeMap<_, _> = (24..88).map(|i| row(i, 0)).collect();
        expected.extend([row(44, 1), row(88, 1)]);
        check(map, expected);
    }

    #[test]
    fn demotion_runs_on_insertion() {
        for n in [0, 1, 30, 31, 32, 33, 63, 64, 65, 128] {
            let mut map = Map::Large((0..n).map(|i| row(i, 0)).collect());
            map.absorb(Map::Small(VecDeque::new()));
            assert!(matches!(&map, Map::Large(_)));
            map.absorb(Map::Large([row(n / 2, 1)].into()));
            assert_eq!(matches!(&map, Map::Small(_)), n < 32);
            let mut expected: BTreeMap<_, _> = (0..n).map(|i| row(i, 0)).collect();
            expected.extend([row(n / 2, 1)]);
            check(map, expected);
        }
    }

    #[test]
    fn consuming_wrapped_source_and_tree() {
        let mut ring = VecDeque::with_capacity(64);
        ring.extend((0..64).map(|i| row(i, 1)));
        ring.drain(..31);
        ring.extend((64..95).map(|i| row(i, 1)));
        assert!(!ring.as_slices().1.is_empty());
        let mut map = Map::Small((0..48).map(|i| row(i, 0)).collect());
        map.absorb(Map::Small(ring));
        map.absorb(Map::Large((60..180).map(|i| row(i, 2)).collect()));
        let mut expected: BTreeMap<_, _> = (0..48).map(|i| row(i, 0)).collect();
        expected.extend((31..95).map(|i| row(i, 1)));
        expected.extend((60..180).map(|i| row(i, 2)));
        check(map, expected);
    }
}
