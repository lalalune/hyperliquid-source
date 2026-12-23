// MIT. Shared prefixes, duplicates, and sparse final nodes.
#[test]
fn right_edge_counts() {
    for n in (10u16..=18).chain(142..=151).chain(1726..=1735) {
        let expected: Vec<_> = (0..n)
            .map(|i| {
                let mut k = [0xfe; 20];
                k[18..].copy_from_slice(&i.to_be_bytes());
                k
            })
            .collect();
        let mut map = L1Map::Small(Default::default());
        for &key in expected.iter().rev() {
            map.insert(key, [2; 3]);
        }
        assert_eq!(keys(&map).into_iter().collect::<Vec<_>>(), expected);
        let repeated: BTreeSet<_> = expected.iter().rev().chain(&expected).copied().collect();
        assert_eq!(repeated.into_iter().collect::<Vec<_>>(), expected);
    }
}
