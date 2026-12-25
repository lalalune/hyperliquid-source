use ring::flat::{Key, Map};
use ring::{consume::Threshold, prune::drain};

fn main() {
    let mut keys = Vec::new();
    for high in [u32::MAX, 1 << 31, 1, 0] {
        for low in [0, 1 << 63, u64::MAX] {
            keys.push(Key(low, high));
        }
    }
    let mut cases = 0;
    let mut misses = 0;
    let mut wrapped = 0;
    let mut wrong_tie = 0;
    let mut wrong_miss = 0;
    for mask in 0..4096 {
        let initial: Vec<_> = keys
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(i, k)| (*k, i as u64))
            .collect();
        for start in [0, 1, 6, 11] {
            for &query in &keys {
                let mut map = Map::with_capacity(12);
                map.push_back((query, 99));
                let base = map.front().unwrap() as *const _ as usize;
                map.pop_back();
                for _ in 0..start {
                    map.push_back((query, 99));
                    map.pop_front();
                }
                map.extend(initial.iter().copied());
                if !map.as_slices().1.is_empty() {
                    wrapped += 1;
                }
                let mut row = [0u8; 32];
                row[..8].copy_from_slice(&query.0.to_le_bytes());
                row[8..12].copy_from_slice(&query.1.to_le_bytes());
                let mut h = 1;
                let mut n = 1;
                drain(
                    &[[0; 32], row],
                    &mut h,
                    &mut n,
                    Threshold {
                        limit: 0,
                        offset: 0,
                    },
                    &mut map,
                )
                .unwrap();
                assert_eq!((h, n), (0, 0));
                // Linear reference. On a hit the sorted prefix through the key
                // disappears. Only the shorter-side decision changes storage.
                let (skip, advance) = if let Some(i) = initial.iter().position(|x| x.0 == query) {
                    let suffix = initial.len() - 1 - i;
                    if suffix == i && suffix > 0 {
                        wrong_tie += 1;
                    }
                    (i + 1, i + usize::from(suffix >= i))
                } else {
                    misses += 1;
                    if initial
                        .first()
                        .is_some_and(|(k, _)| k.1 > query.1 || (k.1 == query.1 && k.0 < query.0))
                    {
                        wrong_miss += 1;
                    }
                    (0, 0)
                };
                assert!(map.iter().eq(initial[skip..].iter()));
                if let Some(front) = map.front() {
                    assert_eq!(
                        front as *const _ as usize,
                        base + 24 * ((start + advance) % 12)
                    );
                }
                cases += 1;
            }
        }
    }
    assert!(wrong_tie > 0 && wrong_miss > 0);
    println!(
        "cases={cases} misses={misses} wrapped={wrapped} divergent_suffix_on_tie={wrong_tie} divergent_prune_on_miss={wrong_miss}"
    );
}
