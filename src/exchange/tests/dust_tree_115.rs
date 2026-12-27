// SPDX-License-Identifier: MIT
//! Node #115 dust collection with a tree argument and a large balance row.
use clearinghouse::spot_clearinghouse::{SpotBalance, SpotClearinghouse, SpotTokenSpec};
use exchange::spot_dust_gather::gather_dust_to_system;
use node115_base::l1_map::L1Map;
use node115_orderbook::SYSTEM_USER_EE;
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../research/work-items/RE-007-i3916-dust-tree-115/cases.tsv");

fn address(i: usize) -> [u8; 20] {
    [0x20 + i as u8 + u8::from(i >= 0x13); 20]
}

#[test]
fn tree_removal_and_system_credit() {
    let mut counts = [0; 3];
    for line in CASES.lines().skip(1) {
        let fields: [&str; 9] = line.split('\t').collect::<Vec<_>>().try_into().unwrap();
        let num = |i: usize| fields[i].parse::<usize>().unwrap();
        let (n, count, token, special) = (num(0), num(1), num(2), num(3));
        let rows: BTreeMap<_, _> = (0..n)
            .map(|i| {
                (
                    i,
                    SpotBalance {
                        total: (100 + i + special) as u64,
                        hold: (i % 5) as u64,
                        entry_ntl: (2 * i) as u64,
                    },
                )
            })
            .collect();

        // The exchange's public balance projection is a BTreeMap. Exercise
        // the two L1Map operations separately so the representation is tested.
        let mut map = L1Map::Large(rows.clone());
        let read = *map.entry(token).or_default();
        assert_eq!(
            usize::from(matches!(map, L1Map::Large(_))),
            num(7),
            "{line}"
        );
        assert_eq!(map.remove(&token), Some(read), "{line}");
        let small = matches!(map, L1Map::Small(_));
        assert_eq!(if small { "deque" } else { "btree1" }, fields[4], "{line}");
        assert_eq!(map.len(), num(5), "{line}");
        assert_eq!(usize::from(small), num(8), "{line}");
        let mut retained = rows.clone();
        assert_eq!(retained.remove(&token).unwrap_or_default(), read, "{line}");
        assert!(map.iter().eq(retained.iter()), "{line}");
        counts[if num(7) == 0 {
            0
        } else if small {
            1
        } else {
            2
        }] += 1;

        for high in [false, true] {
            let mut spot = SpotClearinghouse {
                tokens: (0..48)
                    .map(|i| SpotTokenSpec {
                        name: i.to_string(),
                        sz_decimals: 2,
                        wei_decimals: 8,
                    })
                    .collect(),
                ..Default::default()
            };
            let mut users = BTreeMap::new();
            let mut expected = BTreeMap::new();
            for i in 0..count {
                let user = address(i);
                users.insert(user, if high { u64::MAX - i as u64 } else { 0 });
                let single = SpotBalance {
                    total: (i + 1) as u64,
                    hold: 0,
                    entry_ntl: i as u64,
                };
                spot.user_states.insert(
                    user,
                    if i == special {
                        rows.clone()
                    } else {
                        [(token, single)].into()
                    },
                );
                expected.insert(
                    user,
                    if i == special {
                        retained.clone()
                    } else {
                        BTreeMap::new()
                    },
                );
            }
            let group = L1Map::Large(users);
            let keys: Vec<_> = group.iter().map(|(key, _)| *key).collect();
            assert!(keys.iter().copied().eq((0..count).map(address)));
            let mut records = BTreeMap::new();
            let result =
                gather_dust_to_system(&mut spot, &mut records, token, &keys, 1_000_000).unwrap();
            let amount: u64 = fields[6].parse().unwrap();
            let system = SpotBalance {
                total: amount,
                hold: 0,
                entry_ntl: if token == 0 { 0 } else { amount },
            };
            expected.insert(SYSTEM_USER_EE, [(token, system)].into());
            assert_eq!(spot.user_states, expected, "{line}");
            assert_eq!(
                records,
                [(SYSTEM_USER_EE, BTreeSet::from([token]))].into(),
                "{line}"
            );
            assert!(spot.token_fees_collected.is_empty());
            assert_eq!(result.amount, amount, "{line}");
            assert_eq!(result.priced, token != 0, "{line}");
            assert_eq!(result.saturation_reports, 0, "{line}");
        }
    }
    assert_eq!(counts, [18, 15, 57]);
}
