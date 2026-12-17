use bridge::state::{FinishedWithdrawals, WithdrawalHandoff};
use bridge::BridgeRequestKey;

fn key(address: u8, word: u64) -> BridgeRequestKey {
    let mut bytes = [0; 20];
    bytes[19] = address;
    BridgeRequestKey {
        address: bytes,
        word,
    }
}

#[test]
fn present_return_replaces_wrapped_value_and_preserves_caller_payload() {
    let mut map = FinishedWithdrawals::with_capacity(4);
    let mut old = [0xee; 12];
    let middle = key(1, 0);
    let last = key(1, u64::MAX);
    let first = key(0, u64::MAX);
    for (k, byte, head) in [(&first, 7, 3), (&last, 8, 3), (&middle, 9, 2)] {
        map.put(k, [byte; 12], &mut old).unwrap();
        assert_eq!(map.head(), head);
        assert_eq!(old[..4], [0; 4]);
        assert_eq!(old[4..], [0xee; 8]);
    }
    let mut out = [0; 112];
    let value = std::array::from_fn(|i| i as u8 + 1);
    let handoff = WithdrawalHandoff {
        key: last.clone(),
        prefix: [0; 32],
        tagged_lookup: [1; 33],
    };
    handoff.finish(
        &[0x22; 96],
        |k| map.put(k, value, &mut old).unwrap(),
        &mut out,
    );
    assert_eq!(old, [8; 12]);
    assert_eq!(out[3..35], [0x22; 32]);
    assert_eq!(
        map.entries().cloned().collect::<Vec<_>>(),
        [(first, [7; 12]), (middle, [9; 12]), (last, value)]
    );
}

#[test]
fn full_hit_precedes_conversion_and_growth_only_on_miss() {
    for capacity in [0, 1, 63, 64, 65] {
        let mut map = FinishedWithdrawals::with_capacity(capacity);
        let mut old = [0; 12];
        for i in 0..capacity.min(64) as u8 {
            let k = key(1, (i as u64 * 37) % 64);
            map.put(&k, [i; 12], &mut old).unwrap();
        }
        if capacity >= 64 {
            for (i, (k, v)) in map.entries().enumerate() {
                assert_eq!(k, &key(1, i as u64));
                assert_eq!(*v, [((i * 45) % 64) as u8; 12]);
            }
            assert_eq!(map.entries().count(), 64);
        }
        if capacity > 0 {
            map.put(&key(1, 0), [99; 12], &mut old).unwrap();
            assert_eq!(old, [0; 12]);
        }
        assert!(!map.is_tree());
        old.fill(0xab);
        let result = map.put(&key(2, 0), [0; 12], &mut old);
        if capacity < 64 {
            result.unwrap();
            assert_eq!(map.capacity(), (2 * capacity).max(4));
            assert_eq!(old[..4], [0; 4]);
            assert_eq!(old[4..], [0xab; 8]);
            continue;
        }
        result.unwrap();
        assert!(map.is_tree());
        assert_eq!(map.entries().count(), 65);
        assert_eq!(&old[..4], &[0; 4]);
        assert_eq!(&old[4..], &[0xab; 8]);
    }
}

#[test]
fn full_ring_every_head_and_insertion_rank() {
    use std::collections::VecDeque;
    let mut cases = 0;
    for cap in 1..64 {
        for head in 0..cap {
            let mut map = FinishedWithdrawals::with_capacity(cap);
            let mut physical = vec![[0u64; 6]; cap];
            // Prefix insertions decrement the head. Append the rest.
            let split = cap - head;
            for i in (0..split).rev().chain(split..cap) {
                let word = (2 * i + 1) as u64;
                map.put(&key(1, word), [word as u8; 12], &mut [0; 12])
                    .unwrap();
                physical[(head + i) % cap] = [word; 6];
            }
            assert_eq!(map.head(), head);
            for rank in 0..=cap {
                let mut rows = map.clone();
                let mut oracle = VecDeque::from(physical.clone());
                oracle.rotate_left(head);
                assert_eq!(oracle.as_slices().1.len(), head);
                let word = (rank * 2) as u64;
                oracle.insert(rank, [word; 6]);
                let mut old = [0xdd; 12];
                rows.put(&key(1, word), [word as u8; 12], &mut old).unwrap();
                assert_eq!(old[..4], [0; 4]);
                assert_eq!(old[4..], [0xdd; 8]);
                let new_cap = (cap * 2).max(4);
                let grown_head = if cap - head <= head {
                    new_cap - (cap - head)
                } else {
                    head
                };
                let expected = (grown_head + new_cap - usize::from(rank <= cap - rank)) % new_cap;
                assert_eq!((rows.capacity(), rows.head()), (new_cap, expected));
                assert_eq!(oracle.capacity(), new_cap);
                assert_eq!(
                    oracle.as_slices().0.len(),
                    (new_cap - expected).min(cap + 1)
                );
                assert!(rows
                    .entries()
                    .cloned()
                    .eq(oracle.iter().map(|r| (key(1, r[0]), [r[0] as u8; 12]))));
                cases += 1;
            }
        }
    }
    println!("validated {cases} full ring insertions");
    assert_eq!(cases, 87360);
}

#[test]
fn promote_wrapped_rows_and_exchange_tree_values() {
    let mut cases = 0;
    for capacity in [64, 65, 97] {
        for prefix in 1..=64 {
            let mut map = FinishedWithdrawals::with_capacity(capacity);
            let mut rows = Vec::new();
            let mut old = [0; 12];
            for i in (0..prefix).rev().chain(prefix..64) {
                let k = key(1, (1 << 63) + i * 2 + 1);
                let v = std::array::from_fn(|j| 1 + i as u8 + j as u8);
                map.put(&k, v, &mut old).unwrap();
                rows.insert(if i < prefix { 0 } else { rows.len() }, (k, v));
            }
            assert_eq!(map.head(), capacity - prefix as usize);
            for rank in 0..=64 {
                let mut tree = map.clone();
                let mut expected = rows.clone();
                let k = key(1, (1 << 63) + rank * 2);
                old.fill(0xa5);
                tree.put(&k, [77; 12], &mut old).unwrap();
                assert_eq!(old, [0, 0, 0, 0, 165, 165, 165, 165, 165, 165, 165, 165]);
                assert!(tree.is_tree());
                assert_eq!((tree.capacity(), tree.head()), (0, 0));
                expected.insert(rank as usize, (k, [77; 12]));
                for (key, value) in &mut expected {
                    tree.put(key, [93; 12], &mut old).unwrap();
                    assert_eq!(old, *value);
                    *value = [93; 12];
                }
                for k in [key(0, u64::MAX), key(1, 0), key(2, 0)] {
                    old.fill(0xbe);
                    tree.put(&k, [55; 12], &mut old).unwrap();
                    assert_eq!(&old[..4], &[0; 4]);
                    assert_eq!(&old[4..], &[0xbe; 8]);
                    expected.push((k, [55; 12]));
                }
                expected.sort();
                assert!(tree.entries().eq(&expected));
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 12480);
    println!("promotion cases {cases}");
}
