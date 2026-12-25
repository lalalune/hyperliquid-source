// MIT. Reconstructed host map only.
#[test]
fn nested_account_drain() {
    use std::collections::BTreeMap;
    assert_eq!(std::mem::size_of::<(u64, Alt)>(), 96);
    for size in [31u64, 32, 33, 129] {
        let mut accounts = BTreeMap::new();
        for user in 0..33u8 {
            let orders = (0..size)
                .map(|id| (id, Alt(id, true, [user; 79])))
                .collect();
            accounts.insert([user; 20], L1Map::Large(orders));
        }
        let mut t = Tracker([0; 3], L1Map::default(), L1Map::Large(accounts));
        for user in [16u8, 0, 32] {
            let key = [user; 20];
            for id in (0..size).rev() {
                let v = secondary(&mut t, key, id).unwrap();
                assert_eq!((v.0, v.1, v.2), (id, true, [user; 79]));
                assert!(secondary(&mut t, key, id).is_none());
                let remaining = t.2.get(&key);
                assert_eq!(remaining.is_none(), id == 0);
                if let Some(orders) = remaining {
                    assert_eq!(matches!(orders, L1Map::Large(_)), id >= 32);
                    assert!(
                        orders
                            .iter()
                            .map(|(k, v)| (*k, v.0))
                            .eq((0..id).map(|i| (i, i)))
                    );
                }
            }
        }
        assert_eq!(t.2.len(), 30);
        assert!(matches!(t.2, L1Map::Small(_)));
        for (key, orders) in t.2.iter() {
            assert_eq!(orders.len(), size as usize);
            assert_eq!(orders.get(&0).unwrap().2, [key[0]; 79]);
        }
        // Drop the surviving nonempty inner trees as well.
    }
}
