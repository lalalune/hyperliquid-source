use std::collections::VecDeque;
use votes::support::{FlatRow, Payload, SupportMap};

fn key<const N: usize>(x: usize) -> [u8; N] {
    let mut k = [255; N];
    k[N - 2..].copy_from_slice(&(x as u16).to_be_bytes());
    k
}

fn value(x: usize) -> Payload {
    Payload(std::array::from_fn(|j| (x + j * 13) as u8))
}

fn check<const N: usize>(
    low: usize,
    high: usize,
    update: fn(&mut SupportMap<[u8; N]>, [u8; N], Payload) -> Option<Payload>,
) {
    let mut cases = 0;
    for n in 0..=66 {
        for tree in [true, false] {
            for head in if tree { &[0][..] } else { &[0, 1, 33, 66][..] } {
                let before: Vec<_> = (0..n).map(|i| (key(2 * i + 1), value(2 * i + 1))).collect();
                for x in 0..=2 * n {
                    let mut store = if tree {
                        SupportMap::Tree(before.iter().cloned().collect())
                    } else {
                        let mut rows = VecDeque::with_capacity(67);
                        for _ in 0..*head {
                            rows.push_back(FlatRow {
                                key: key(0),
                                value: value(0),
                            });
                            rows.pop_front();
                        }
                        rows.extend(
                            before
                                .iter()
                                .cloned()
                                .map(|(key, value)| FlatRow { key, value }),
                        );
                        assert_eq!(rows.as_slices().1.len(), (head + n).saturating_sub(67));
                        SupportMap::Flat(rows)
                    };
                    let mut expected = before.clone();
                    let hit = x % 2 == 1;
                    let incoming = (key(x), value(190));
                    let old = if hit {
                        Some(std::mem::replace(&mut expected[x / 2], incoming.clone()).1)
                    } else {
                        expected.insert(x / 2, incoming.clone());
                        None
                    };
                    assert_eq!(update(&mut store, incoming.0, incoming.1), old);
                    let expect_tree = (tree && n >= low) || (!hit && n >= high);
                    assert_eq!(matches!(store, SupportMap::Tree(_)), expect_tree);
                    let after: Vec<_> = match store {
                        SupportMap::Tree(t) => t.into_iter().collect(),
                        SupportMap::Flat(q) => q.into_iter().map(|r| (r.key, r.value)).collect(),
                    };
                    assert_eq!(after, expected);
                    cases += 1;
                }
            }
        }
    }
    println!("width {N} passed {cases} transitions");
}

fn main() {
    let args: Vec<usize> = std::env::args()
        .skip(1)
        .map(|s| s.parse().unwrap())
        .collect();
    check(args[0], args[1], SupportMap::<[u8; 20]>::insert);
    check(args[2], args[3], SupportMap::<[u8; 32]>::insert);
}
