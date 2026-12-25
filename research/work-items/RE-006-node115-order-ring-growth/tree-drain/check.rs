use ring::{consume::Threshold, flat::Key, prune::Levels, tree::Tree};

fn main() {
    let mut keys = Vec::new();
    for high in [u32::MAX, 1 << 31, 1, 0] {
        for low in (0..16).chain([1 << 63, u64::MAX]) {
            keys.push(Key(low, high));
        }
    }
    let mut cases = 0;
    let mut misses = 0;
    let mut late = 0;
    let mut exact32 = 0;
    for n in 0..=keys.len() {
        for shift in 0..keys.len() {
            // Select circularly but retain the explicit unsigned priority order.
            let entries: Vec<_> = keys
                .iter()
                .enumerate()
                .filter(|(i, _)| (i + shift) % keys.len() < n)
                .map(|(i, k)| (*k, i as u64))
                .collect();
            let mut tree = Tree::new();
            for &(k, v) in entries.iter().rev() {
                tree.insert(k, v);
            }
            for &key in &keys {
                let mut levels = Levels::Tree(tree.clone());
                let mut row = [0u8; 32];
                row[..8].copy_from_slice(&key.0.to_le_bytes());
                row[8..12].copy_from_slice(&key.1.to_le_bytes());
                let (mut head, mut length) = (0, 1);
                levels
                    .drain(
                        &[row],
                        &mut head,
                        &mut length,
                        Threshold {
                            limit: 0,
                            offset: 0,
                        },
                    )
                    .unwrap();
                assert_eq!((head, length), (0, 0));
                let hit = entries.iter().position(|x| x.0 == key);
                let remaining = &entries[hit.map_or(0, |i| i + 1)..];
                // Ascertain capacity at the first sub-32 state, before further pruning.
                let after_attempt = n - usize::from(hit.is_some());
                if remaining.len() < 32 {
                    let Levels::Flat(map) = levels else { panic!() };
                    assert_eq!(map.capacity(), after_attempt.min(31));
                    assert_eq!(map, remaining);
                    assert!(map.as_slices().1.is_empty());
                    if hit.is_none() {
                        misses += 1;
                    }
                    if after_attempt >= 32 {
                        late += 1;
                    }
                } else {
                    let Levels::Tree(map) = levels else { panic!() };
                    assert!(map.into_iter().eq(remaining.iter().copied()));
                    if remaining.len() == 32 {
                        exact32 += 1;
                    }
                }
                cases += 1;
            }
        }
    }
    assert!(misses > 0 && late > 0 && exact32 > 0);
    println!("cases={cases} below32_miss={misses} crossed_in_prefix={late} kept32={exact32}");
}
