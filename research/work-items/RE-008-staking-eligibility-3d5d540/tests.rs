use lookup::{Inner, Key, Outer, Profile, State, map::L1Map};
use std::collections::VecDeque;
fn id(n: u8) -> Key {
    let mut k = [0; 20];
    k[19] = n;
    k
}
fn map<T: Clone>(tree: bool, items: &[(Key, T)]) -> L1Map<Key, T> {
    if tree {
        return L1Map::Large(items.iter().cloned().collect());
    }
    let mut d = VecDeque::with_capacity(items.len() + 2);
    let cap = d.capacity();
    for _ in 0..cap - 1 {
        d.push_back(items[0].clone());
    }
    for _ in 0..cap - 3 {
        d.pop_front();
    }
    d.extend(items.iter().cloned());
    d.pop_front();
    d.pop_front();
    assert!(!d.as_slices().1.is_empty());
    L1Map::Small(d)
}
#[test]
fn eligibility() {
    assert_eq!(std::mem::offset_of!(State, profiles), 0xd0);
    assert_eq!(std::mem::offset_of!(State, outer), 0xf0);
    assert_eq!(std::mem::offset_of!(State, threshold), 0x308);
    assert_eq!(std::mem::size_of::<(Key, Profile)>(), 112);
    assert_eq!(std::mem::size_of::<(Key, Inner)>(), 56);
    assert_eq!(std::mem::size_of::<(Key, [u64; 3])>(), 48);
    let protected = BTreeSet::from([id(0), id(1)]);
    let maxima = u64::MAX;
    let mut count = 0;
    for shape in 0..8 {
        // 0 protected, no profile. 1 protected. 2 no outer. 3 lacks a diagonal.
        let profiles = map(
            shape & 1 != 0,
            &(1..=7).map(|k| (id(k), [0; 11])).collect::<Vec<_>>(),
        );
        let nested = |key: u8, amount| {
            map(
                shape & 4 != 0,
                &[
                    (id(0), [maxima; 3]),
                    (id(key), [amount, maxima, maxima]),
                    (id(9), [maxima; 3]),
                ],
            )
        };
        let outer: Outer = map(
            shape & 2 != 0,
            &[
                (id(3), nested(8, maxima)),
                (id(4), nested(4, 0)),
                (id(5), nested(5, 4)),
                (id(6), nested(6, 5)),
                (id(7), nested(7, maxima)),
            ],
        );
        for threshold in [0, 1, 4, 5, 6, 1 << 63, maxima] {
            let state = State::probe(profiles.clone(), outer.clone(), threshold);
            for limit in [0, 1, 2, 3, 5, 8, 9, usize::MAX] {
                for prev in [false, true] {
                    for weights in 0..256u16 {
                        let rows: Vec<_> = [0, 3, 1, 4, 6, 7, 5, 2, 6]
                            .iter()
                            .map(|&n| (id(n), if weights & (1 << n) != 0 { maxima } else { 0 }))
                            .collect();
                        let mut expected = vec![];
                        for &(k, w) in &rows {
                            if expected.len() == limit {
                                break;
                            }
                            let eligible = match k[19] {
                                0 => false,
                                1 | 7 => true,
                                2..=4 => threshold == 0,
                                5 => threshold <= 4,
                                6 => threshold <= 5,
                                _ => unreachable!(),
                            };
                            if eligible {
                                expected.push((k, w))
                            }
                        }
                        let mut flag = prev;
                        let ptr = rows.as_ptr();
                        let result = project(rows, &state, &protected, &mut flag, limit);
                        assert_eq!(result.as_ptr(), ptr);
                        assert_eq!(result, expected);
                        assert_eq!(flag, prev || expected.iter().any(|(_, w)| *w != 0));
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 229376);
    println!("{} mixed eligibility cases passed", count);
}

#[test]
fn empty_and_zero_budget() {
    let profiles = map(true, &[(id(1), [0; 11])]);
    let state = State::probe(profiles, map(true, &[]), 0);
    let protected = BTreeSet::new();
    for capacity in [0, 1, 17] {
        for limit in [0, 1, usize::MAX] {
            for initial in [false, true] {
                let mut rows = Vec::with_capacity(capacity);
                if capacity > 0 && limit == 0 {
                    rows.push((id(1), u64::MAX));
                }
                let ptr = rows.as_ptr();
                let mut seen = initial;
                let result = project(rows, &state, &protected, &mut seen, limit);
                assert!(result.is_empty());
                assert_eq!(result.as_ptr(), ptr);
                assert_eq!(result.capacity(), capacity);
                assert_eq!(seen, initial);
            }
        }
    }
    println!("18 empty or zero-budget cases passed");
}
