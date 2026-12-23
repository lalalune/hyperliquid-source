// MIT. Exercise the nested secondary index with repeated deletes.
#[test]
fn account_drain() {
    for reverse in [false, true] {
        for stride in [1usize, 17, 250] {
            let mut tree = std::collections::BTreeMap::new();
            let mut expected = Vec::new();
            for i in 0..251u8 {
                let mut key = [0; 20];
                key[19] = i;
                expected.push(key);
            }
            for &u in &expected {
                let i = u[19];
                let value = Alt(i.into(), true, [i; 79]);
                tree.insert(u, L1Map::Small([(7, value)].into()));
            }
            let mut t = Tracker([0; 3], L1Map::default(), L1Map::Large(tree));
            for step in 0..251 {
                let n = expected.len();
                let rank = step * stride % 251;
                let mut u = [0; 20];
                u[19] = if reverse { 250 - rank } else { rank } as u8;
                assert!(secondary(&mut t, u, 8).is_none());
                assert_eq!(t.2.len(), n);
                assert!(matches!(&t.2, L1Map::Large(_)) == (n >= 32));
                let row = secondary(&mut t, u, 7).unwrap();
                assert_eq!(row.2, [u[19]; 79]);
                expected.retain(|k| *k != u);
                assert!(
                    t.2.iter()
                        .map(|(k, m)| (*k, m.get(&7).unwrap().0))
                        .eq(expected.iter().map(|k| (*k, u64::from(k[19]))))
                );
            }
        }
    }
}
