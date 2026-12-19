#[test]
fn drop_event_tree_and_ring() {
    use std::collections::{BTreeMap, VecDeque};

    for n in [0, 1, 11, 12, 256] {
        let mut map = BTreeMap::new();
        let mut ring = VecDeque::new();
        for i in 0..n {
            let k = [i as u8; 20];
            let v = vec![i as u64; i % 5];
            assert!(map.insert(k, v.clone()).is_none());
            ring.push_back(payload::Item(k, v));
        }
        assert_eq!(map.len(), n);
        assert_eq!(ring.len(), n);
        drop(Event::Map(payload::Store::Map(map)));
        drop(Event::Map(payload::Store::Queue(ring)));
    }
}

#[test]
fn reserve_boundaries() {
    fn exercise<T: Copy>(element: T) {
        let mut rows = vec![element];
        rows.reserve(8);
        assert!(rows.capacity() >= 9);
        assert_eq!(rows.len(), 1);
        assert!(rows.try_reserve(usize::MAX).is_err());
        assert_eq!(rows.len(), 1);
    }
    exercise(());
    exercise(0u8);
    exercise(0u16);
    exercise([0u8; 20]);
    exercise([0u8; 2048]);
    let mut aligned = vec![Aligned([1; 64])];
    aligned.reserve(8);
    assert!(aligned.capacity() >= 9);
    assert_eq!((aligned.as_ptr() as usize) % 64, 0);
    assert_eq!(aligned[0].0, [1; 64]);
}

#[test]
fn account_lookup_transitions() {
    for tree in [false, true] {
        for n in [0u8, 1, 31, 32, 63, 64, 65] {
            for user in [0, n / 2, n, u8::MAX] {
                let pairs = (0..n).map(|i| ([i; 20], L1Map::default()));
                let mut accounts: Accounts<Trigger> = if tree {
                    L1Map::Large(pairs.collect())
                } else {
                    L1Map::Small(pairs.collect())
                };
                let hit = matches!(entry_ref(&mut accounts, &[user; 20]), Entry::Occupied(_));
                assert_eq!(hit, user < n);
                let remains_tree = if tree { n >= 32 } else { !hit && n >= 64 };
                assert_eq!(matches!(accounts, L1Map::Large(_)), remains_tree);
                assert_eq!(accounts.len(), usize::from(n));
                for i in 0..n {
                    assert!(accounts.get(&[i; 20]).is_some());
                }
            }
        }
    }
}
