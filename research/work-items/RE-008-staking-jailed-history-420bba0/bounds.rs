// SPDX-License-Identifier: MIT
include!("probe.rs");

#[test]
fn rounds_and_retention() {
    use std::mem::{offset_of, size_of};
    assert_eq!(offset_of!(Tracker, period), 40);
    assert_eq!(offset_of!(Tracker, current), 48);
    assert_eq!(offset_of!(Tracker, max), 72);
    assert_eq!(size_of::<(u64, BTreeSet<Addr>)>(), 32);
    let mut cases = 0;
    let mut wrapped = 0;
    for tree in [false, true] {
        for count in [0u64, 1, 2, 11, 12, 31, 32, 80] {
            for last in [100, u64::MAX - 1, u64::MAX] {
                for period in [0u64, 1, 3, u64::MAX] {
                    for round in [0, 99, 100, 101, 102, 103, 104, u64::MAX - 1, u64::MAX] {
                        for max in [0, 1, 30, 32, 100] {
                            for live in [0, 15] {
                                let mut expected = BTreeMap::new();
                                for i in 0..count {
                                    expected.insert(last - i, BTreeSet::from([[i as u8; 20]]));
                                }
                                let history = if tree {
                                    History::Large(expected.clone())
                                } else {
                                    let mut ring = VecDeque::with_capacity(count as usize + 1);
                                    for _ in 0..2 {
                                        ring.push_back((0, BTreeSet::new()));
                                    }
                                    ring.pop_front();
                                    ring.extend(expected.clone());
                                    ring.pop_front();
                                    wrapped += usize::from(!ring.as_slices().1.is_empty());
                                    History::Small(ring)
                                };
                                let mut t = Tracker {
                                    history,
                                    opaque: 87,
                                    period,
                                    max,
                                    current: (0..live).map(|x| [255 - x; 20]).collect(),
                                };
                                let current = t.current.clone();
                                // Independent widened deadline. No pruning when the branch skips.
                                let due = (last as u128 + period as u128).min(u64::MAX as u128);
                                if count == 0 || round as u128 >= due {
                                    expected.insert(round, current.clone());
                                    expected = expected.into_iter().rev().take(max).collect();
                                }
                                t.record(round);
                                assert_eq!(t.current, current);
                                assert_eq!(t.opaque, 87);
                                t.current.clear();
                                let got: Vec<_> = match t.history {
                                    History::Small(r) => r.into(),
                                    History::Large(m) => m.into_iter().collect(),
                                };
                                assert_eq!(got, expected.into_iter().collect::<Vec<_>>());
                                cases += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    assert_eq!(cases, 17280);
    assert!(wrapped > 0);
    println!("cases={cases} wrapped={wrapped}");
}
