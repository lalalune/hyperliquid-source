// SPDX-License-Identifier: MIT
mod retirement_transition;
use retirement_transition::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
fn key(n: u16) -> Address {
    let mut key = [0x51; 20];
    key[18..].copy_from_slice(&n.to_be_bytes());
    key
}
fn rows(n: usize) -> Vec<(Address, Retirement)> {
    (0..n)
        .map(|i| {
            (
                key((2 * i + 2) as u16),
                Retirement {
                    history_key: i as u64 + 99,
                    owner: key(999),
                },
            )
        })
        .collect()
}
fn ring<T: Clone>(items: &[T], shift: usize) -> VecDeque<T> {
    if items.is_empty() {
        return VecDeque::new();
    }
    let mut q = VecDeque::with_capacity(items.len() + 2);
    let head = shift % q.capacity();
    // Keep the first live item while removing padding, then append the rest.
    // This preserves a nonzero physical head and can wrap without rotating
    // the logical order back to the original physical arrangement.
    for _ in 0..head {
        q.push_back(items[0].clone());
    }
    q.push_back(items[0].clone());
    for _ in 0..head {
        q.pop_front();
    }
    q.extend(items[1..].iter().cloned());
    q
}

fn flat(f: &Followups) -> Vec<(Address, Retirement)> {
    match f {
        Followups::Compact(q) => q.iter().copied().collect(),
        Followups::Tree(t) => t.iter().map(|(k, v)| (*k, *v)).collect(),
    }
}
#[test]
fn exhaustive_transition_and_preservation() {
    let mut count = 0;
    let mut wrapped = 0;
    for n in [0, 1, 2, 11, 30, 31, 32, 33, 62, 63, 64, 65, 80] {
        for tree in [false, true] {
            for shift in [0, 1, 7, 31] {
                for probe in 0..(2 * n + 4) {
                    for member in [false, true] {
                        let before = rows(n);
                        let signer = key(probe as u16);
                        let owner = key(401);
                        let history_rows = [(17, [0x18; 72]), (3, [0x34; 72]), (9, [0x91; 72])];
                        let history = History::Compact(ring(&history_rows, shift));
                        let mut state = State {
                            history: history.clone(),
                            retired: BTreeSet::from([key(701)]),
                            followups: if tree {
                                Followups::Tree(before.iter().copied().collect())
                            } else {
                                Followups::Compact(ring(&before, shift))
                            },
                        };
                        if let Followups::Compact(q) = &state.followups {
                            if !q.as_slices().1.is_empty() {
                                wrapped += 1;
                            }
                        }
                        if member {
                            state.retired.insert(signer);
                        }
                        // Separate ordered-list oracle: linear search, no binary search,
                        // BTreeMap transition, or implementation helper reuse.
                        let mut expected = before.clone();
                        let hit = expected.iter().position(|r| r.0 == signer);
                        let replacement = Retirement {
                            history_key: 9,
                            owner,
                        };
                        if let Some(index) = hit {
                            expected[index].1 = replacement;
                        } else {
                            expected.push((signer, replacement));
                            expected.sort_by_key(|r| r.0);
                        }
                        let expected_tree = if tree && n >= 32 {
                            true
                        } else {
                            hit.is_none() && n >= 64
                        };
                        state.record_retirement(&owner, &signer);
                        assert_eq!(
                            matches!(state.followups, Followups::Tree(_)),
                            expected_tree,
                            "n={n} tree={tree} hit={hit:?}"
                        );
                        assert_eq!(flat(&state.followups), expected);
                        assert_eq!(state.history, history);
                        assert_eq!(state.retired, BTreeSet::from([key(701), signer]));
                        count += 1;
                    }
                }
            }
        }
    }
    assert!(wrapped > 0);
    println!("transition comparisons: {count}; physically wrapped: {wrapped}");
}
#[test]
fn history_boundaries_and_full_key_width() {
    for tree in [false, true] {
        for keys in [
            vec![],
            vec![0],
            vec![u64::MAX],
            vec![u64::MAX, 0, 1],
            vec![0, 1 << 63, u64::MAX],
        ] {
            let entries: Vec<_> = keys.iter().map(|k| (*k, [0xa7; 72])).collect();
            let history = if tree {
                History::Tree(entries.iter().copied().collect())
            } else {
                History::Compact(ring(&entries, 1))
            };
            let expected = if tree {
                keys.iter().max().copied().unwrap_or(0)
            } else {
                keys.last().copied().unwrap_or(0)
            };
            for byte in [0, 15, 16, 19] {
                let signer = [0x48; 20];
                let mut neighbor = signer;
                neighbor[byte] += 1;
                let old = Retirement {
                    history_key: 33,
                    owner: key(44),
                };
                let mut state = State {
                    history: history.clone(),
                    retired: BTreeSet::from([neighbor]),
                    followups: Followups::Compact(VecDeque::from([(neighbor, old)])),
                };
                state.record_retirement(&key(90), &signer);
                assert_eq!(
                    flat(&state.followups),
                    vec![
                        (
                            signer,
                            Retirement {
                                history_key: expected,
                                owner: key(90)
                            }
                        ),
                        (neighbor, old)
                    ]
                );
                assert_eq!(state.history, history);
                assert_eq!(state.retired, BTreeSet::from([signer, neighbor]));
            }
        }
    }
}
#[test]
fn sequential_updates_and_hysteresis() {
    let mut state = State {
        history: History::Tree(BTreeMap::new()),
        retired: BTreeSet::new(),
        followups: Followups::Compact(VecDeque::new()),
    };
    for n in 0..65 {
        state.record_retirement(&key(n + 500), &key(n));
        assert_eq!(matches!(state.followups, Followups::Tree(_)), n >= 64);
    }
    // Replacement at compact length 64 must not promote, despite the limit.
    let all = rows(64);
    state.followups = Followups::Compact(all.into_iter().collect());
    state.record_retirement(&key(801), &key(2));
    assert!(matches!(state.followups, Followups::Compact(_)));
    // Tree boundary is tested before insertion: 31 becomes compact with 32.
    state.followups = Followups::Tree(rows(31).into_iter().collect());
    state.record_retirement(&key(802), &key(1));
    assert!(matches!(&state.followups,Followups::Compact(q) if q.len()==32));
}
