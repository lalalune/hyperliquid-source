// #3917. The rest of w7_split stays unchanged. These fields own their maps.
// The key and value widths are layout witnesses, with no protocol operations.
type FieldA = L1Map<[u64; 4], [u64; 9]>;

const _: () = {
    assert!(size_of::<([u64; 4], [u64; 9])>() == 104);
    assert!(size_of::<(NoVoter, [u64; 9])>() == 72);
    assert!(size_of::<Inner64A>() == 64);
    assert!(std::mem::offset_of!(Inner64A, b) == 32);
    assert!(size_of::<(u64, Entry40)>() == 48);
    assert!(std::mem::offset_of!(Entry40, decided) == 32);
    assert!(std::mem::offset_of!(EpochTracker, map) == 24);
};

#[cfg(test)]
mod tests {
    use super::*;

    fn row(k: u64) -> (u64, Entry40) {
        let first = ([k; 4], [k; 9]);
        let a = if k & 1 == 0 {
            L1Map::Small(VecDeque::from([first]))
        } else {
            L1Map::Large(BTreeMap::from([first]))
        };
        let inner = Inner64A {
            a,
            b: L1Map::Small(VecDeque::with_capacity(3)),
        };
        let votes = if k & 2 == 0 {
            L1Map::Small(VecDeque::from([((), inner)]))
        } else {
            L1Map::Large(BTreeMap::from([((), inner)]))
        };
        let decided = if k & 4 == 0 {
            Decided::Decided(())
        } else {
            Decided::Undecided
        };
        (k, Entry40 { votes, decided })
    }

    #[test]
    fn repeated_split() {
        let map = L1Map::Large((0..=64).chain([u64::MAX]).map(row).collect());
        let mut tr = EpochTracker { _pad0: [0; 3], map };
        for (cut, start, stop, left) in [
            (0, 0, 0, 66),
            (32, 0, 32, 34),
            (34, 32, 34, 32),
            (35, 34, 35, 31),
            (35, 35, 35, 31),
            (u64::MAX, 35, 65, 1),
        ] {
            assert_eq!(
                prune_before(&mut tr, cut),
                (start..stop).collect::<Vec<_>>()
            );
            assert_eq!(tr.map.len(), left);
            assert_eq!(matches!(tr.map, L1Map::Small(_)), left < 32);
            for (&key, entry) in tr.map.iter() {
                let pair = entry.votes.get(&()).unwrap();
                assert_eq!(pair.a.get(&[key; 4]), Some(&[key; 9]));
                assert!(pair.b.is_empty());
            }
        }
    }

    #[test]
    fn wrapped_split() {
        let mut ring = VecDeque::with_capacity(8);
        ring.extend((0..8).map(row));
        ring.drain(..6);
        ring.extend((8..14).map(row));
        assert_eq!(ring.as_slices().1.len(), 6);
        let mut tr = EpochTracker {
            _pad0: [0; 3],
            map: L1Map::Small(ring),
        };
        assert_eq!(prune_before(&mut tr, 10), [6, 7, 8, 9]);
        assert_eq!(prune_before(&mut tr, 20), [10, 11, 12, 13]);
        assert!(prune_before(&mut tr, u64::MAX).is_empty());
    }
}

// Fault injection on a 64-byte row. This fixture deliberately permits
// multiple positions so both slices of a wrapped deque can be exercised.
#[cfg(test)]
mod cleanup {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static SEEN: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }

    struct Row([u64; 8]);

    impl Drop for Row {
        fn drop(&mut self) {
            SEEN.with_borrow_mut(|seen| seen.push(self.0[0]));
            assert_ne!(self.0[0], self.0[1], "test drop");
        }
    }

    #[test]
    fn both_slices_survive_one_unwind() {
        assert_eq!(size_of::<Row>(), size_of::<super::Inner64A>());
        for fail in [6, 7, 8, 9, u64::MAX] {
            let mut rows: VecDeque<_> = (0..8).map(|k| Row([k, fail, 0, 0, 0, 0, 0, 0])).collect();
            rows.drain(..6);
            rows.extend((8..10).map(|k| Row([k, fail, 0, 0, 0, 0, 0, 0])));
            let (head, tail) = rows.as_slices();
            assert_eq!((head.len(), tail.len()), (2, 2));
            SEEN.with_borrow_mut(Vec::clear);
            let result = std::panic::catch_unwind(|| drop(rows));
            assert_eq!(result.is_err(), fail != u64::MAX);
            SEEN.with_borrow(|seen| assert_eq!(seen, &[6, 7, 8, 9]));
        }
    }
}
