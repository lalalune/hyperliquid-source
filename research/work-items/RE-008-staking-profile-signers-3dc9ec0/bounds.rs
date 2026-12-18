use std::mem::{offset_of, size_of};
fn key(i: usize) -> Key {
    let mut k = [0; 20];
    k[19] = i as u8;
    k
}

fn main() {
    assert_eq!(size_of::<Profile>(), 88);
    assert_eq!(offset_of!(Profile, signer), 60);
    assert_eq!(size_of::<(Key, Profile)>(), 112);
    assert_eq!(offset_of!(State, profiles), 0xd0);
    assert_eq!(offset_of!(State, jailed), 0x180);
    assert_eq!(offset_of!(State, retired), 0x1e8);
    let mut count = 0;
    for n in [0, 1, 2, 3, 4, 5, 11, 12, 19, 20, 21, 63, 64, 65, 100] {
        for tree in [false, true] {
            for repeated in [false, true] {
                for retired_tree in [false, true] {
                    let signer = |i| key(2 * if repeated { i % 5 } else { i });
                    let rows = (0..n).map(|i| {
                        (
                            key(i + 1),
                            Profile {
                                prefix: [0xab; 60],
                                signer: signer(i),
                                tail: 9,
                            },
                        )
                    });
                    let profiles = if tree {
                        L1Map::Large(rows.collect())
                    } else {
                        let mut ring = VecDeque::with_capacity(n + 1);
                        for _ in 0..n {
                            ring.push_back((
                                key(0),
                                Profile {
                                    prefix: [0; 60],
                                    signer: key(0),
                                    tail: 0,
                                },
                            ));
                        }
                        ring.extend(rows.take(1));
                        ring.drain(..n);
                        for i in 1..n {
                            ring.push_back((
                                key(i + 1),
                                Profile {
                                    prefix: [0xab; 60],
                                    signer: signer(i),
                                    tail: 9,
                                },
                            ));
                        }
                        if n > 1 {
                            assert!(!ring.as_slices().1.is_empty());
                        }
                        L1Map::Small(ring)
                    };
                    let projected: Vec<_> = profiles.values().map(|v| v.signer).collect();
                    assert_eq!(projected, (0..n).map(signer).collect::<Vec<_>>());
                    let retired = [(key(1), [0; 4]), (key(5), [0; 4])];
                    let retired = if retired_tree {
                        L1Map::Large(retired.into())
                    } else {
                        L1Map::Small(retired.into())
                    };
                    let mut s = State {
                        before: [0; 0xd0],
                        profiles,
                        middle: [0; 0x90],
                        jailed: (0..=201).map(key).collect(),
                        after: [0; 0x50],
                        retired,
                    };
                    let expected = (0..n)
                        .map(signer)
                        .chain([key(1), key(5)])
                        .collect::<BTreeSet<_>>();
                    restore(&mut s);
                    assert_eq!(s.jailed, expected);
                    restore(&mut s);
                    assert_eq!(s.jailed, expected);
                    count += 1;
                }
            }
        }
    }
    println!("{count} profile and restore cases");
}
