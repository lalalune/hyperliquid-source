//! Replays the tag-4 rows that `research/work-items/RE-001-i3914-l1-shared-tag4-vault-equity/verify.py`
//! ran end to end through node #115 `0x2c32960` -> `0x23659e0` -> `0x44ab020` (static interpretation of
//! the target bytes; the node never ran). Each collected value is `vaults::followers::follower_equity_projection`
//! of the swept user in one vault, in collection order; the sum is `l1_shared::sweep_valuation::tag4`.

use std::collections::{BTreeMap, HashMap, VecDeque};

use l1_shared::sweep_valuation::{tag4, SweepPanic};
use vaults::followers::{follower_equity_projection, FollowerMap, FollowerState};
use vaults::Address;

fn address(n: u64) -> Address {
    let mut bytes = [0u8; 20];
    bytes[12..].copy_from_slice(&n.to_be_bytes());
    bytes
}

fn list<'a>(field: &'a str, sep: char) -> impl Iterator<Item = &'a str> {
    field.split(sep).filter(|s| !s.is_empty() && *s != "-")
}

#[test]
fn target_vectors() {
    let text = include_str!("sweep_tag4_vaults_vectors.tsv");
    let (mut rows, mut vaults_seen, mut ok) = (0, 0, 0);
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 8, "{line}");
        let rate = f64::from_bits(u64::from_str_radix(cols[0], 16).unwrap());
        let clearinghouses: usize = cols[1].parse().unwrap();
        let user = address(cols[2].parse().unwrap());
        let amounts: HashMap<Address, i64> = list(cols[4], ',')
            .map(|kv| {
                let (k, v) = kv.split_once(':').unwrap();
                (address(k.parse().unwrap()), v.parse().unwrap())
            })
            .collect();
        let mut values = Vec::new();
        let mut overflows = 0;
        if clearinghouses != 0 {
            // 0x2c32960 checks the registry before it collects anything.
            for vault in list(cols[3], ';') {
                let f: Vec<&str> = vault.split('|').collect();
                let followers: Vec<(Address, FollowerState)> = list(f[3], ',')
                    .map(|kv| {
                        let (k, bits) = kv.split_once(':').unwrap();
                        let share = f64::from_bits(u64::from_str_radix(bits, 16).unwrap());
                        (address(k.parse().unwrap()), FollowerState { share })
                    })
                    .collect();
                let map = match f[4] {
                    "b" => FollowerMap::Large(followers.into_iter().collect::<BTreeMap<_, _>>()),
                    "d" => FollowerMap::Small(followers.into_iter().collect::<VecDeque<_>>()),
                    other => panic!("form {other}"),
                };
                let children: Vec<Address> = list(f[2], ',').map(|c| address(c.parse().unwrap())).collect();
                let (projected, ovf) = follower_equity_projection(
                    &map,
                    &user,
                    address(f[0].parse().unwrap()),
                    f[1].parse().unwrap(),
                    &children,
                    |a| amounts[&a],
                );
                assert!(projected >= 0, "{line}");
                values.push(projected as u64);
                overflows += ovf;
                vaults_seen += 1;
            }
        }
        let got = match tag4(clearinghouses, &values, rate) {
            Ok(r) => {
                ok += 1;
                (r.value.to_string(), r.diagnostics.to_string())
            }
            Err(SweepPanic::Unwrap | SweepPanic::NoClearinghouse) => ("panic:unwrap".into(), "-".into()),
            Err(SweepPanic::NegOverflow) => ("panic:neg".into(), "-".into()),
            Err(SweepPanic::NoTokenRow) => ("panic:row".into(), "-".into()),
        };
        assert_eq!(got, (cols[5].to_string(), cols[6].to_string()), "{line}");
        assert_eq!(overflows.to_string(), cols[7], "{line}");
        rows += 1;
    }
    assert_eq!((rows, vaults_seen, ok), (682, 2764, 613));
}
