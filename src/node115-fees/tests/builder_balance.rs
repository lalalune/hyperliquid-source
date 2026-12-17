use node115_fees::{BuilderFeeRegistry, perp_summary::PerpSummary, vlm::VolumeMap};

fn put(bytes: &mut [u8], at: usize, n: u64) {
    bytes[at..at + 8].copy_from_slice(&n.to_le_bytes());
}

#[test]
fn balance_precedes_count_and_uses_builder() {
    let user = [0; 20];
    let mut builder = user;
    builder[19] = 1;
    let mut header = [0; 72];
    put(&mut header, 16, 1);
    for count in [0, 10, 11] {
        for balance in [i64::MIN, -1, 0, 99_999_999, 100_000_000, i64::MAX] {
            let mut row = [0; 152];
            row[128..148].copy_from_slice(&builder);
            put(&mut row, 72, balance as u64);
            let map = VolumeMap {
                header: &header,
                rows: &[row],
                index_storage: &[],
            };
            let snapshot = PerpSummary {
                dex: &[0; 0x510],
                users: &map,
                resolve: &|_| panic!(),
            };
            assert_eq!(snapshot.amount(&user), 0);
            let mut registry = BuilderFeeRegistry::default();
            for i in 0..count {
                registry.approve(user, [i; 20], 0.001).unwrap();
            }
            let before = registry.approvals.clone();
            let result = registry.approve_with_balance(user, builder, 0.0005, Some(&snapshot));
            let status = result
                .err()
                .map(|e| e.status_word().unwrap())
                .unwrap_or(0x1a2);
            let expected = if balance <= 99_999_999 {
                0x138
            } else if count == 11 {
                0x13c
            } else {
                0x1a2
            };
            assert_eq!(status, expected);
            if status == 0x1a2 {
                assert_eq!(registry.approvals[&(user, builder)], 0.0005);
            } else {
                assert_eq!(registry.approvals, before);
            }
            registry
                .approve_with_balance(user, builder, 0.0, None)
                .unwrap();
            assert_eq!(registry.approvals, before);
            if count > 0 {
                registry
                    .approve_with_balance(user, user, 0.0, None)
                    .unwrap();
                assert!(!registry.approvals.contains_key(&(user, user)));
            }
            println!("B {count} {balance} {status:03x}");
        }
    }
}

#[test]
fn wrapped_and_ordered_saturate_in_visit_order() {
    let mut header = [0; 72];
    put(&mut header, 16, 1);
    let mut dex = [0; 0x510];
    put(&mut dex, 0x150, 9);
    put(&mut dex, 0x158, 3);
    let mut prices = [0; 288];
    let mut ring = [0; 216];
    let mut nodes = [[0; 0x338]; 3];
    for (i, delta) in [5i64, -8, 1].into_iter().enumerate() {
        put(&mut prices, 96 * i + 32, 1);
        let slot = 72 * ((i + 2) % 3);
        put(&mut ring, slot, 10000 + i as u64);
        put(&mut ring, slot + 8, 1 << 32);
        put(&mut ring, slot + 24, delta as u64);
        let node = &mut nodes[i];
        node[0x322] = 1;
        put(node, 0x2c8, 10000 + i as u64);
        put(node, 0, 1 << 32);
        put(node, 16, delta as u64);
    }
    put(&mut nodes[1], 0x328, 1);
    put(&mut nodes[1], 0x330, 3);
    let resolve = |p| match p {
        9 => Some(&prices[..]),
        4 => Some(&ring[..]),
        1..=3 => Some(&nodes[p as usize - 1][..]),
        _ => None,
    };
    for (cap, ptr, head) in [(3, 4, 2), (3, 4, 5), (1 << 63, 2, 1)] {
        let mut row = [0; 152];
        for (at, n) in [
            (0, cap),
            (8, ptr),
            (16, head),
            (24, 3),
            (72, i64::MAX as u64 - 1),
        ] {
            put(&mut row, at, n);
        }
        let map = VolumeMap {
            header: &header,
            rows: &[row],
            index_storage: &[],
        };
        let snapshot = PerpSummary {
            dex: &dex,
            users: &map,
            resolve: &resolve,
        };
        assert_eq!(snapshot.amount(&[0; 20]), i64::MAX - 7);
    }
}
