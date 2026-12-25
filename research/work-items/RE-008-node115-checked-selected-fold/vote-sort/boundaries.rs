// MIT. Host-only tests inside the vote input module.
#[test]
fn address_order_boundaries() {
    for n in [0u16, 1, 20, 21, 32, 33, 64, 65, 204, 205, 206] {
        let mut map = L1Map::Small(Default::default());
        let mut expected = Vec::new();
        for i in 0..n {
            let mut key = [0x80; 20];
            key[19] = i as u8;
            expected.push(key);
        }
        for &k in expected.iter().rev() {
            map.insert(k, [1; 3]);
        }
        let shuffled: BTreeSet<_> = expected.iter().step_by(2)
            .chain(expected.iter().skip(1).step_by(2)).copied().collect();
        assert_eq!(shuffled.into_iter().collect::<Vec<_>>(), expected);
        assert_eq!(keys(&map).into_iter().collect::<Vec<_>>(), expected);
    }
}
