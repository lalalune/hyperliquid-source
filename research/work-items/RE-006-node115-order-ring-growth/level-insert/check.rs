use ring::{
    flat::{Key, Map},
    prune::Levels,
};

fn main() {
    // Enumerated in priority order, independent of Key::cmp and locate.
    let mut keys = Vec::new();
    for primary in [u32::MAX, 1 << 31, 1, 0] {
        for tie in (0..16).chain([1 << 63, u64::MAX]) {
            keys.push(Key(tie, primary));
        }
    }
    let (mut total, mut promoted, mut retained, mut short, mut ties) = (0, 0, 0, 0, 0);
    for n in 0..=keys.len() {
        let cap = n + 3;
        for shift in 0..8 {
            let entries: Vec<_> = keys
                .iter()
                .enumerate()
                .filter(|(i, _)| (i + shift * 9) % keys.len() < n)
                .map(|(i, k)| (i, (*k, i as u64)))
                .collect();
            for (q, &key) in keys.iter().enumerate() {
                let at = entries.partition_point(|e| e.0 < q);
                let mut expected: Vec<_> = entries.iter().map(|e| e.1).collect();
                let old = if entries.get(at).is_some_and(|e| e.0 == q) {
                    expected[at].1 = u64::MAX;
                    Some(q as u64)
                } else {
                    expected.insert(at, (key, u64::MAX));
                    None
                };
                for start in [None, Some(0), Some(cap / 2), Some(cap - 1)] {
                    let mut levels = if let Some(h) = start {
                        let mut rows = Map::with_capacity(cap);
                        for _ in 0..h {
                            rows.push_back((key, 0));
                            rows.pop_front();
                        }
                        rows.extend(entries.iter().map(|e| e.1));
                        Levels::Flat(rows)
                    } else {
                        Levels::Tree(entries.iter().rev().map(|e| e.1).collect())
                    };
                    assert_eq!(levels.insert(key, u64::MAX), old);
                    let tree = if start.is_none() {
                        n >= 32
                    } else {
                        old.is_none() && n >= 64
                    };
                    match levels {
                        Levels::Tree(t) => {
                            assert!(tree);
                            assert!(t.into_iter().eq(expected.iter().copied()));
                            promoted += usize::from(start.is_some());
                        }
                        Levels::Flat(rows) => {
                            assert!(!tree);
                            assert_eq!(rows, expected);
                            if let Some(h) = start {
                                let front = old.is_none() && at <= n - at;
                                let head = (h + cap - usize::from(front)) % cap;
                                assert_eq!(rows.as_slices().0.len(), rows.len().min(cap - head));
                                ties +=
                                    usize::from(front && at == n - at && head + rows.len() > cap);
                                retained += usize::from(n >= 64);
                            } else {
                                short += 1;
                            }
                        }
                    }
                    total += 1;
                }
            }
        }
    }
    println!(
        "cases={total} promotions={promoted} large_flat_hits={retained} short_tree={short} split_ties={ties}"
    );
    assert!(promoted > 0 && retained > 0 && short > 0 && ties > 0);
}
