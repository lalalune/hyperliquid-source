// SPDX-License-Identifier: MIT

fn addr(n: u8) -> Address {
    let mut a = [45; 20];
    a[19] = n;
    Address(a)
}

fn ring<T>(mut v: Vec<T>) -> VecDeque<T> {
    let mut d = VecDeque::with_capacity(v.len());
    d.extend(v.split_off(v.len() / 2));
    for x in v.into_iter().rev() {
        d.push_front(x);
    }
    d
}

fn main() {
    assert_eq!(size_of::<Profile>(), 88);
    assert_eq!(std::mem::offset_of!(Profile, signer), 60);
    assert_eq!(std::mem::offset_of!(Context, profiles), 208);
    assert_eq!(size_of::<Owned<Address, u64>>(), 72);
    let mut cases = 0;
    for n in [0u8, 1, 2, 3, 4, 5, 10, 11, 12, 19, 20, 21, 63, 64, 65, 128] {
        for owners_tree in [false, true] {
            for profile_tree in [false, true] {
                for collision in [false, true] {
                    let mut input = vec![];
                    let mut profiles = vec![];
                    let mut expected = BTreeMap::new();
                    for i in 0..n {
                        let weight = if i == 0 { u64::MAX } else { u64::from(i - 1) };
                        input.push((addr(i), weight));
                        let mut projected = i;
                        if i % 3 != 2 {
                            projected = if collision { 2 } else { 255 - i };
                            profiles.push((
                                addr(i),
                                Profile {
                                    prefix: [0; 7],
                                    tag: 0,
                                    signer: addr(projected),
                                    tail: 0,
                                },
                            ));
                        }
                        expected.insert(projected, weight);
                    }
                    let ctx = Context {
                        prefix: [0; 26],
                        profiles: if profile_tree {
                            L1Map::Large(profiles.into_iter().collect())
                        } else {
                            L1Map::Small(ring(profiles))
                        },
                    };
                    let rows = if owners_tree {
                        Owned::Large(input.into_iter().collect::<BTreeMap<_, _>>().into_iter())
                    } else {
                        Owned::Small(ring(input).into_iter())
                    };
                    let result = owners(rows, &ctx);
                    assert_eq!(matches!(result, L1Map::Large(_)), expected.len() > 64);
                    let pairs: Vec<_> = match result {
                        L1Map::Small(r) => r.into_iter().collect(),
                        L1Map::Large(t) => t.into_iter().collect(),
                    };
                    assert_eq!(pairs.len(), expected.len());
                    for ((a, w), (k, v)) in pairs.into_iter().zip(expected) {
                        assert!(a == addr(k));
                        assert_eq!(w, v);
                    }
                    cases += 1;
                }
            }
        }
    }
    println!("{cases} signer cases");
}
