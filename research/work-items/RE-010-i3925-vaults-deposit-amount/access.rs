#[cfg(test)]
#[test]
fn entry_paths() {
    use std::num::NonZeroU32;
    let old = Time(NonZeroU32::MIN, [1, 2]);
    let new = Time(NonZeroU32::MAX, [3, 4]);
    for large in [false, true] {
        for n in [31u8, 32, 63, 64, 65] {
            if !large && n > 64 {
                continue;
            }
            for k in [0u8, 1, 31, 32, 61, 62, 125, 126, 129, 255] {
                let keys = (0..n).map(|i| [2 * i + 1; 20]);
                let scalars = keys.clone().map(|u| (u, -1.25));
                let states = keys.map(|u| (u, FollowerState::new(old)));
                let (mut amounts, mut followers) = if large {
                    (
                        L1Map::Large(scalars.collect()),
                        L1Map::Large(states.collect()),
                    )
                } else {
                    (
                        L1Map::Small(scalars.collect()),
                        L1Map::Small(states.collect()),
                    )
                };
                let key = [k; 20];
                let found = k % 2 == 1 && k / 2 < n;
                let amount: &mut f64 = amounts.entry(key).or_default();
                assert_eq!(
                    amount.to_bits(),
                    if found { (-1.25f64).to_bits() } else { 0 }
                );
                *amount += 2.0;
                let state = followers.entry(key).or_insert(FollowerState::new(new));
                assert_eq!(state.first.0, if found { old.0 } else { new.0 });
                assert_eq!(state.last.1, if found { old.1 } else { new.1 });
                state.share = *amount;
                let expected = if found { 0.75 } else { 2.0 };
                assert_eq!(amounts.get(&key), Some(&expected));
                assert_eq!(followers.get(&key).unwrap().share, expected);
                for len in [amounts.len(), followers.len()] {
                    assert_eq!(len, usize::from(n) + usize::from(!found));
                }
                let tree = if large { n >= 32 } else { n == 64 && !found };
                assert_eq!(amounts.is_large(), tree);
                assert_eq!(followers.is_large(), tree);
            }
        }
    }
}
