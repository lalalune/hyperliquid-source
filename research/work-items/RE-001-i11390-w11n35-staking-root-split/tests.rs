// SPDX-License-Identifier: MIT
#[path = "probe.rs"]
mod implementation;
use implementation::{split, Key, Value};
use std::collections::BTreeMap;
fn rank(k: Key) -> i128 {
    ((k.day as i128 + (1i128 << 31)) << 64) + ((k.second as i128) << 32) + k.fraction as i128
}
fn check(keys: &[Key], cut: Key, mode: usize) -> usize {
    let mut sequence = keys.to_vec();
    if mode == 1 {
        sequence.reverse();
    }
    if mode == 2 && !sequence.is_empty() {
        let n = sequence.len();
        for i in 0..n {
            sequence.swap(i, (i * 7919 + 17) % n);
        }
    }
    let mut map = BTreeMap::<Key, Value>::new();
    for k in sequence {
        map.insert(k, vec![[rank(k) as u8; 32]; (rank(k) as usize % 3) + 1]);
    }
    let mut expected: Vec<_> = map
        .iter()
        .map(|(&k, v)| (rank(k), k, v.clone(), v.as_ptr() as usize))
        .collect();
    expected.sort_by_key(|r| r.0);
    let upper = split(&mut map, &cut);
    for (side, m) in [(false, &map), (true, &upper)] {
        let want: Vec<_> = expected
            .iter()
            .filter(|r| (r.0 >= rank(cut)) == side)
            .collect();
        assert_eq!(m.len(), want.len(), "split length at {cut:?} mode {mode}");
        for ((k, v), e) in m.iter().zip(want) {
            assert_eq!(*k, e.1);
            assert_eq!(*v, e.2);
            assert_eq!(
                v.as_ptr() as usize,
                e.3,
                "payload moved without reallocating"
            );
        }
    }
    let total = map.len() + upper.len();
    assert_eq!(total, keys.len());
    total
}
#[test]
fn split_boundaries_and_ownership() {
    let mut cases = 0;
    let mut rows = 0;
    let mut extreme = vec![];
    for day in [i32::MIN, -1, 0, 1, i32::MAX] {
        for second in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
            for fraction in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
                extreme.push(Key {
                    day,
                    second,
                    fraction,
                });
            }
        }
    }
    for mode in 0..3 {
        for &cut in &extreme {
            rows += check(&extreme, cut, mode);
            cases += 1;
        }
    }
    for n in [
        0, 1, 2, 5, 10, 11, 12, 13, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 1024, 4096,
    ] {
        let keys: Vec<_> = (0..n)
            .map(|i| Key {
                day: (i as i32) - 2048,
                second: (i as u32).wrapping_mul(0x8000_0001),
                fraction: ((i as u32) * 2),
            })
            .collect();
        let positions: Vec<_> = if n <= 256 {
            (0..=n).collect()
        } else {
            vec![0, 1, 5, 11, 12, n / 2, n - 2, n - 1, n]
        };
        for mode in 0..3 {
            for i in &positions {
                let cut = Key {
                    day: (*i as i32) - 2048,
                    second: (*i as u32).wrapping_mul(0x8000_0001),
                    fraction: (*i as u32) * 2,
                };
                rows += check(&keys, cut, mode);
                cases += 1;
                if *i < n {
                    rows += check(
                        &keys,
                        Key {
                            fraction: cut.fraction + 1,
                            ..cut
                        },
                        mode,
                    );
                    cases += 1;
                }
            }
        }
    }
    println!("cases={cases} rows={rows}; signed/unsigned extremes, exact and absent cuts, shapes, payload pointer preservation passed");
}
