use governance::{Delegation, Delegations};
use l1_map::L1Map;


fn address(i: u8) -> Address {
    let mut key = [0; 20];
    key[19] = i;
    Address(key)
}

fn rows<T>(tree: bool, items: impl Iterator<Item = (Address, T)>) -> L1Map<Address, T> {
    if tree {
        L1Map::Large(items.collect())
    } else {
        let data: Vec<_> = items.collect();
        let mut ring = std::collections::VecDeque::with_capacity(data.len());
        let split = data.len() / 2;
        let mut data = data;
        let tail = data.split_off(split);
        ring.extend(tail);
        for item in data.into_iter().rev() {
            ring.push_front(item);
        }
        if split != 0 {
            assert!(!ring.as_slices().1.is_empty());
        }
        L1Map::Small(ring)
    }
}

#[test]
fn extend_only_user() {
    let times = [
        time::stamp(-1, 86399, 999_999_999),
        time::stamp(1, 0, 0),
        time::stamp(1, 1, 0),
        time::stamp(1, 1, 1),
        time::stamp(1, 1, 999_999_999),
        time::stamp(2, 0, 0),
    ];
    assert_eq!(size_of::<Delegations>(), 64);
    assert_eq!(size_of::<Delegation>(), 24);
    assert_eq!(std::mem::offset_of!(Delegation, locked_until), 8);
    for outer in [false, true] {
        for inner in [false, true] {
            for n in [0, 1, 11, 12, 63, 128] {
                for who in [0, 1, 32, 63, 64] {
                    let users = (1..=63).map(|u| {
                        let locks = (0..n).map(|v| {
                            (address(v), Delegation {
                                wei: u64::from(u) * 1000 + u64::from(v),
                                locked_until: times[v as usize % times.len()],
                            })
                        });
                        (address(u), rows(inner, locks))
                    });
                    let mut d = Delegations(rows(outer, users), [u64::MAX; 4]);
                    for i in [3, 1, 3, 5] {
                        staking::extend(&mut d, address(who), times[i]);
                        for u in 1..=63 {
                            let values = d.0.get_mut(&address(u)).unwrap();
                            let mut count = 0;
                            for (key, value) in values.iter_mut() {
                                assert!(*key == address(count));
                                let initial = count as usize % times.len();
                                let want = if u == who { initial.max(i.max(3)) } else { initial };
                                assert!(value.locked_until == times[want]);
                                assert_eq!(value.wei, u64::from(u) * 1000 + u64::from(count));
                                count += 1;
                            }
                            assert_eq!(count, n);
                        }
                        assert_eq!(d.1, [u64::MAX; 4]);
                    }
                }
            }
        }
    }
}
