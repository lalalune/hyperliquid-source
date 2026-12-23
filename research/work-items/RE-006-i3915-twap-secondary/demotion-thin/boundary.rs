// MIT. Host-only fixtures for the two layouts in secondary.rs.
#[test]
fn demotion_after_tree_lookup() {
    use std::collections::BTreeMap;
    for n in [0u64, 1, 31, 32, 33, 64] {
        let keys: Vec<_> = (0..n).map(|i| u64::MAX - 2 * (n - 1 - i)).collect();
        for id in keys.iter().copied().chain([0, u64::MAX - 1]) {
            let mut a = L1Map::Large(
                keys.iter()
                    .rev()
                    .map(|&k| (k, Alt(k, true, [k as u8; 79])))
                    .collect::<BTreeMap<_, _>>(),
            );
            let mut b = L1Map::Large(
                keys.iter()
                    .rev()
                    .map(|&k| (k, Live([k; 4], [3; 2], false, [k as u8; 69])))
                    .collect::<BTreeMap<_, _>>(),
            );
            let hit = keys.contains(&id);
            assert_eq!(
                a.remove(&id).map(|v| (v.0, v.1, v.2)),
                hit.then_some((id, true, [id as u8; 79]))
            );
            assert_eq!(
                b.remove(&id).map(|v| (v.0, v.1, v.2, v.3)),
                hit.then_some(([id; 4], [3; 2], false, [id as u8; 69]))
            );
            let keep = keys.iter().copied().filter(|&k| k != id);
            let small = keep.clone().count() < 32;
            assert_eq!(matches!(a, L1Map::Small(_)), small);
            assert_eq!(matches!(b, L1Map::Small(_)), small);
            assert!(
                a.iter()
                    .map(|(k, v)| (*k, v.0, v.1, v.2))
                    .eq(keep.clone().map(|k| (k, k, true, [k as u8; 79])))
            );
            assert!(
                b.iter()
                    .map(|(k, v)| (*k, v.0, v.1, v.2, v.3))
                    .eq(keep.map(|k| (k, [k; 4], [3; 2], false, [k as u8; 69])))
            );
        }
    }
}
