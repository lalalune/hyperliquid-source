//! Replays rows interpreted from node #115's `Vault::follower_state_summary`
//! (`0x44ac610..0x44acdb8`, RE-001-node115-vaults-behavior-followers).

use std::collections::{BTreeMap, VecDeque};

use vaults::followers::{follower_state_summary, FollowerMap, FollowerState};
use vaults::Address;

fn address(text: &str) -> Address {
    let mut bytes = [0u8; 20];
    bytes[12..].copy_from_slice(&text.parse::<u64>().unwrap().to_be_bytes());
    bytes
}

fn bits(text: &str) -> u64 {
    u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap()
}

fn build_map(spec: &str, entries: &[(Address, FollowerState)]) -> FollowerMap<FollowerState> {
    if spec == "btree" {
        let mut map = BTreeMap::new();
        for &(key, val) in entries {
            map.insert(key, val);
        }
        FollowerMap::Large(map)
    } else {
        let parts: Vec<&str> = spec.split(':').collect();
        assert_eq!(parts[0], "deque", "unexpected map_kind {spec}");
        let cap: usize = parts[1].parse().unwrap();
        let head: usize = parts[2].parse().unwrap();
        let mut deque = VecDeque::with_capacity(cap.max(entries.len()));
        for _ in 0..head {
            deque.push_back(([0u8; 20], FollowerState { share: 0.0 }));
            deque.pop_front();
        }
        for &(key, val) in entries {
            deque.push_back((key, val));
        }
        FollowerMap::Small(deque)
    }
}

#[test]
fn follower_state_summary_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut non_zero = 0usize;
    let mut leader_misses = 0usize;
    let mut sub_ovfs = 0usize;
    for row in include_str!("follower_state_summary_115.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let map_spec = field[0];
        let leader = address(field[1]);
        let entries: Vec<(Address, FollowerState)> = field[2]
            .split(',')
            .filter(|item| *item != "-")
            .map(|item| {
                let (k, b) = item.split_once(':').unwrap();
                (address(k), FollowerState { share: f64::from_bits(bits(b)) })
            })
            .collect();
        let mode: u32 = field[3].parse().unwrap();
        let parent = address(field[4]);
        let children: Vec<Address> = field[5]
            .split(',')
            .filter(|item| *item != "-")
            .map(address)
            .collect();
        let amounts: Vec<i64> = field[6]
            .split(',')
            .filter(|item| *item != "-")
            .map(|item| item.parse().unwrap())
            .collect();
        let _perp_present = field[7] == "1";
        let perp_value: i64 = field[8].parse().unwrap();
        let expected_dist: u64 = field[9].parse().unwrap();
        let expected_lookups: Vec<Address> = field[10]
            .split(',')
            .filter(|item| *item != "-")
            .map(address)
            .collect();
        let expected_perps_called = field[11] == "1";
        let expected_add_ovf: usize = field[12].parse().unwrap();
        let expected_sub_ovf: usize = field[13].parse().unwrap();

        let followers = build_map(map_spec, &entries);
        let mut lookups = Vec::new();
        let mut perps_queried = Vec::new();
        let res = follower_state_summary(
            &followers,
            &leader,
            parent,
            mode,
            &children,
            |addr| {
                lookups.push(addr);
                amounts[lookups.len() - 1]
            },
            |addr| {
                perps_queried.push(addr);
                perp_value
            },
        );

        assert_eq!(res.max_distributable, expected_dist, "{row}");
        assert_eq!(res.perps_called, expected_perps_called, "{row}");
        assert_eq!(res.add_overflows, expected_add_ovf, "{row}");
        assert_eq!(res.sub_overflows, expected_sub_ovf, "{row}");
        assert_eq!(lookups, expected_lookups, "{row}");
        if expected_perps_called {
            assert_eq!(perps_queried, vec![parent], "{row}");
        } else {
            assert!(perps_queried.is_empty(), "{row}");
            leader_misses += 1;
        }
        if res.max_distributable > 0 {
            non_zero += 1;
        }
        sub_ovfs += res.sub_overflows;
        checked += 1;
    }
    assert!(checked >= 400, "unexpected row count: {checked}");
    assert!(non_zero > 100, "too few non-zero results: {non_zero}");
    assert!(leader_misses > 10, "too few leader misses: {leader_misses}");
    assert!(sub_ovfs >= 2, "too few subtraction overflows: {sub_ovfs}");
}
