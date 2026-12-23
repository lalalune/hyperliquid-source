// MIT. Check 20-byte ordering across successive pivot sampling depths.
#[test]
fn recursive_samples() {
    for n in [63usize, 64, 65, 511, 512, 513, 4095, 4096, 4097] {
        let mut map = L1Map::Small(Default::default());
        let mut ordered = Vec::new();
        for i in 0..n {
            let mut key = [0x80; 20];
            key[18..].copy_from_slice(&(i as u16).to_be_bytes());
            ordered.push(key);
        }
        let mixed: Vec<_> = (0..n)
            .map(|i| ordered[i.reverse_bits().wrapping_shr(n.leading_zeros()) % n])
            .collect();
        for &k in mixed.iter().chain(ordered.iter().rev()) {
            map.insert(k, [1; 3]);
        }
        let set: BTreeSet<_> = mixed.into_iter().chain(ordered.iter().copied()).collect();
        assert_eq!(set.into_iter().collect::<Vec<_>>(), ordered);
        assert_eq!(keys(&map).into_iter().collect::<Vec<_>>(), ordered);
    }
}
