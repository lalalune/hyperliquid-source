//! Static #115 replay of 0x44abfb0 and 0x44a97b0, including the two independent equity walks.
use std::collections::BTreeMap;

use vaults::{
    distribute::{distribute_vault, VaultDistributeOutcome, VaultFollowerDistributeState},
    followers::FollowerMap,
    lifecycle::{aggregate_vault_equity, max_withdrawable_for_user},
    Address,
};

const ROWS: &str =
    include_str!("../../../research/work-items/RE-010-i3925-vaults-parent-settlement/parent.tsv");

fn key(index: u8) -> Address {
    let mut address = [0; 20];
    address[19] = index;
    address
}

fn walk(amounts: &str, trace: &mut Vec<u8>) -> i64 {
    let values: Vec<i64> = amounts.split(',').map(|s| s.parse().unwrap()).collect();
    let children: Vec<_> = (1..values.len()).map(|i| key(i as u8)).collect();
    aggregate_vault_equity(key(0), 2, &children, |address| {
        trace.push(address[19]);
        values[usize::from(address[19])]
    })
    .0
}

fn distribution(f: &[&str], equity: i64, trace: &mut Vec<u8>) {
    let closed = walk(f[3], trace) == 0;
    assert_eq!(closed, f[8] == "1");
    let mut followers: Vec<_> = f[4]
        .split(',')
        .filter(|s| *s != "-")
        .enumerate()
        .map(|(i, weight)| VaultFollowerDistributeState {
            user: key(101 + i as u8),
            weight_fraction: weight.parse().unwrap(),
            vault_entry_usd: 4_000_000,
            net_deposit: f[5].parse().unwrap(),
        })
        .collect();
    let rate = f[6].parse().unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        distribute_vault(
            Some(10_000_000),
            equity,
            12_000_000,
            12_000_000,
            rate,
            &mut followers,
        )
    }));
    if f[7] == "panic" {
        assert!(result.is_err());
        assert_eq!(followers.len(), 1);
        assert_eq!(
            format!(
                "{}:{}",
                followers[0].vault_entry_usd, followers[0].net_deposit
            ),
            f[9]
        );
        return;
    }
    let VaultDistributeOutcome::Ok {
        tag,
        distributed_usd,
        total_follower_ledger_change,
        leader_residual,
        payouts,
        ..
    } = result.unwrap()
    else {
        panic!("rejected {f:?}")
    };
    assert_eq!((tag, distributed_usd), (0x1a2, 10_000_000));
    assert_eq!(payouts.len(), followers.len());
    if f[7] == "ok" {
        assert_eq!(total_follower_ledger_change.to_string(), f[11]);
        assert_eq!(leader_residual.to_string(), f[12]);
        // The interpreter totals the individual credit calls in unbounded arithmetic.
        let sum: i128 = payouts.iter().map(|p| i128::from(p.commission_usd)).sum();
        assert_eq!(sum.to_string(), f[13]);
    } else {
        assert_eq!(f[7], "short");
        assert_eq!(leader_residual, -2_500_000);
    }
    let actual: Vec<_> = followers
        .iter()
        .zip(payouts)
        .map(|(state, p)| {
            assert_eq!(state.user, p.user);
            let credits = format!("{}:{}", p.transfer_to_user, p.commission_usd);
            if f[7] == "short" {
                credits
            } else {
                format!("{}:{}:{credits}", state.vault_entry_usd, state.net_deposit)
            }
        })
        .collect();
    assert_eq!(
        if actual.is_empty() {
            "-".to_owned()
        } else {
            actual.join(";")
        },
        f[9]
    );
}

#[test]
fn parent_equity_and_follower_results() {
    let mut counts = (0, 0, 0);
    for line in ROWS.lines() {
        let f: Vec<_> = line.split('\t').collect();
        let mut trace = vec![];
        let equity = walk(f[2], &mut trace);
        if f[1] == "projection" {
            counts.2 += 1;
        }
        let expected_trace = match f[0] {
            "max" => {
                counts.0 += 1;
                let query = key(f[3].parse().unwrap());
                let mut map = BTreeMap::new();
                if query != key(0) {
                    for address in (2..=22).step_by(2).map(key) {
                        map.insert(
                            address,
                            if query == address {
                                f[4].parse().unwrap()
                            } else {
                                0.01
                            },
                        );
                    }
                }
                let followers = FollowerMap::Large(map);
                let result = followers.get(&query).map_or(0, |&share| {
                    max_withdrawable_for_user(equity, share, query == key(12))
                });
                assert_eq!(result.to_string(), f[5], "{line}");
                f[6]
            }
            "dist" => {
                counts.1 += 1;
                distribution(&f, equity, &mut trace);
                f[10]
            }
            _ => panic!("unknown vector {line}"),
        };
        assert_eq!(
            trace
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(","),
            expected_trace
        );
    }
    assert_eq!(counts, (11, 14, 4));
}
