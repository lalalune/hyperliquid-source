use super::*;

fn check<K: Ord, V: Default>(key: impl Fn(u64) -> K) {
    let rows = |n: u64| (0..n).map(|i| (key(i), V::default()));
    let mut ring = L1Map::Small(rows(63).collect());
    ring.entry(key(63)).or_default();
    assert!(matches!(ring, L1Map::Small(_)));
    ring.entry(key(0)).or_default();
    assert_eq!(ring.len(), 64);
    assert!(matches!(ring, L1Map::Small(_)));
    ring.entry(key(64)).or_default();
    assert!(matches!(ring, L1Map::Large(_)));
    assert_eq!(ring.len(), 65);
    for i in 0..65 {
        assert!(ring.contains_key(&key(i)));
    }
    for n in [31, 32] {
        let mut tree = L1Map::Large(rows(n).collect());
        tree.entry(key(0)).or_default();
        assert_eq!(tree.len(), n as usize);
        assert_eq!(matches!(tree, L1Map::Small(_)), n < 32);
    }
}

#[test]
fn event_entry() {
    check::<_, Record<Payload, Digest, Address, ()>>(|n| EventKey {
        block_number: n,
        t: 0,
        event: Event::Deposit,
        log_index: 0,
        tx_hash: Digest([0; 32]),
    });
}

#[test]
fn report_entry() {
    check::<_, Votes<Digest, Address, ()>>(|n| Payload {
        user: Address([0; 20]),
        usd: n,
    });
}

#[test]
fn withdrawal_entry() {
    check::<_, Votes<Digest, NoVoter, Signature>>(|n| Payload {
        user: Address([0; 20]),
        usd: n,
    });
}

#[test]
fn collect_ten_across_split_and_tree() {
    use std::collections::VecDeque;
    for n in [0u64, 9, 10, 11, 65] {
        let mut ring = VecDeque::with_capacity(16);
        // Keep a sentinel while moving the head, then append the real keys.
        let advance = ring.capacity() - 4;
        ring.resize(advance, (0, ()));
        ring.drain(..advance - 1);
        ring.extend((0..n).map(|i| (i, ())));
        ring.pop_front();
        if n == 11 {
            assert_eq!(ring.as_slices().0.len(), 4);
        }
        let tree = ring.iter().copied().collect();
        for map in [L1Map::Small(ring), L1Map::Large(tree)] {
            let keys: Vec<&u64> = map.iter().take(10).map(|(key, _)| key).collect();
            assert!(keys.into_iter().copied().eq(0..n.min(10)));
        }
    }
}
