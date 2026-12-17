//! Replays rows interpreted from node #115's `Vault::follower_equity_projection`
//! (`0x44ab020..0x44ab49b`, RE-001-node115-vaults-behavior-followers).

use std::collections::{BTreeMap, VecDeque};

use vaults::followers::{follower_equity_projection, FollowerMap, FollowerState};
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
        // Advance ring head to exercise wrapped VecDeque layout when head > 0.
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
fn follower_equity_projection_matches_interpreted_binary_rows() {
    let mut checked = 0usize;
    let mut non_zero = 0usize;
    let mut misses = 0usize;
    for row in include_str!("follower_equity_projection_115.tsv").lines().skip(1) {
        let field: Vec<&str> = row.split('\t').collect();
        let map_spec = field[0];
        let user = address(field[1]);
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
        let expected_projected: i64 = field[7].parse().unwrap();
        let expected_lookups: Vec<Address> = field[8]
            .split(',')
            .filter(|item| *item != "-")
            .map(address)
            .collect();
        let expected_overflows: usize = field[9].parse().unwrap();

        let followers = build_map(map_spec, &entries);
        let mut lookups = Vec::new();
        let (projected, overflows) =
            follower_equity_projection(&followers, &user, parent, mode, &children, |addr| {
                lookups.push(addr);
                amounts[lookups.len() - 1]
            });

        assert_eq!(projected, expected_projected, "{row}");
        assert_eq!(lookups, expected_lookups, "{row}");
        assert_eq!(overflows, expected_overflows, "{row}");
        if projected > 0 {
            non_zero += 1;
        }
        if expected_lookups.is_empty() {
            misses += 1;
        }
        checked += 1;
    }
    assert_eq!(checked, 574);
    assert!(non_zero > 100, "too few positive projections: {non_zero}");
    assert!(misses > 20, "too few non-follower short-circuits: {misses}");
}
