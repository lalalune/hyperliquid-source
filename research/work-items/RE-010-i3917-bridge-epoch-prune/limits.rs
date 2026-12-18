#[cfg(test)]
mod prune_tests {
    use super::*;

    fn row(k: u64) -> (u64, Entry40) {
        let inner = Inner64A {
            a: (None, None, 0, 0),
            b: L1Map::Small(VecDeque::new()),
        };
        let votes = match k % 3 {
            0 => L1Map::Small(VecDeque::new()),
            1 => L1Map::Small(VecDeque::from([((), inner)])),
            _ => L1Map::Large(BTreeMap::from([((), inner)])),
        };
        let decided = if k % 2 == 0 {
            Decided::Decided(())
        } else {
            Decided::Undecided
        };
        (k, Entry40 { votes, decided })
    }

    fn check(map: L1Map<u64, Entry40>, keys: &[u64], cutoff: u64) {
        let mut tracker = EpochTracker { _pad0: [0; 3], map };
        let removed = prune_before(&mut tracker, cutoff);
        let retained: Vec<u64> = tracker.map.iter().map(|(&k, _)| k).collect();
        let split = keys.partition_point(|k| *k < cutoff);
        assert_eq!(removed, &keys[..split]);
        assert_eq!(retained, &keys[split..]);
    }

    #[test]
    fn tree_and_wrapped_deque() {
        for cutoff in [0, 1, 31, 32, 33, 63, 64, u64::MAX] {
            let keys = (0..64).collect::<Vec<u64>>();
            check(
                L1Map::Large(keys.iter().copied().map(row).collect()),
                &keys,
                cutoff,
            );
            let mut ring = VecDeque::with_capacity(64);
            ring.extend((0..16).map(row));
            ring.push_back(row(0));
            ring.drain(..16);
            ring.extend((1..64).map(row));
            assert!(!ring.as_slices().1.is_empty());
            check(L1Map::Small(ring), &keys, cutoff);
        }
    }

    #[test]
    fn empty_missing_equal_and_max() {
        for keys in [vec![], vec![0], vec![1, 5, u64::MAX]] {
            for cutoff in [0, 1, 3, 5, u64::MAX] {
                check(
                    L1Map::Small(keys.iter().copied().map(row).collect()),
                    &keys,
                    cutoff,
                );
            }
        }
    }
}
