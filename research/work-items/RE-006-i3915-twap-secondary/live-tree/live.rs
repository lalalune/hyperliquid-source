// MIT. The outer key comparison includes the last byte, across the sign boundary.
#[test]
fn live_last_order_prunes_account() {
    for n in [31usize, 32, 33, 256] {
        let user = |i: usize| {
            let mut key = [0x56; 20];
            key[19] = i as u8;
            key
        };
        let row = |i: usize, k| Live([i as u64; 4], [k; 2], false, [i as u8; 69]);
        let mut tree = std::collections::BTreeMap::new();
        let mut survivors: Vec<_> = (0..n).collect();
        for &i in survivors.iter().rev() {
            let orders = L1Map::Small([(7, row(i, 7)), (9, row(i, 9))].into());
            tree.insert(user(i), orders);
        }
        let mut t = Tracker([0; 3], L1Map::Large(tree), L1Map::default());
        while !survivors.is_empty() {
            let mid = survivors.len() / 2;
            let i = survivors[mid];
            let was_tree = matches!(&t.1, L1Map::Large(_));
            assert!(matches!(take(&mut t, user(i), 7),
                Ok(Record::Live(v)) if v.1 == [7; 2] && v.3 == [i as u8; 69]));
            assert!(matches!(take(&mut t, user(i), 7), Err(Failure::Missing)));
            assert_eq!(t.1.len(), survivors.len());
            assert_eq!(matches!(&t.1, L1Map::Large(_)), was_tree);
            assert!(matches!(take(&mut t, user(i), 9),
                Ok(Record::Live(v)) if v.1 == [9; 2] && v.0 == [i as u64; 4]));
            survivors.remove(mid);
            assert_eq!(matches!(&t.1, L1Map::Large(_)), survivors.len() >= 32);
            assert!(matches!(take(&mut t, user(i), 9), Err(Failure::Missing)));
            assert!(
                t.1.iter()
                    .map(|(u, m)| (*u, m.len(), m.get(&9).unwrap().3))
                    .eq(survivors.iter().map(|&j| (user(j), 2, [j as u8; 69])))
            );
        }
    }
}
