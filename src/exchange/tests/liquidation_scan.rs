//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-liquidation-scan/verify.py.

use std::collections::BTreeMap;

use exchange::backstop_withdrawal::WithdrawStop;
use exchange::bole_position::{Leg, LegFault, Position, UserPositions};
use exchange::liquidation_scan::*;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::token_scaling::TokenDecimals;

fn word(text: &str) -> u64 {
    text.parse().unwrap()
}

/// `key:value/value` entries.
fn entries(text: &str) -> impl Iterator<Item = (u64, Vec<&str>)> {
    let rows = text.split(' ').filter(|row| !matches!(*row, "-" | "none"));
    rows.map(|row| {
        let (key, values) = row.split_once(':').unwrap();
        (word(key), values.split('/').collect())
    })
}

/// `size/wei` for each token, or once with a count before it.
fn tokens(text: &str) -> Vec<TokenDecimals> {
    let decimals = |row: &str| {
        let (size, wei) = row.split_once('/').unwrap();
        TokenDecimals {
            sz_decimals: size.parse().unwrap(),
            wei_decimals: wei.parse().unwrap(),
        }
    };
    match text.split_once('x') {
        Some((count, row)) => vec![decimals(row); count.parse().unwrap()],
        None => text.split(' ').map(decimals).collect(),
    }
}

/// Only the shares are listed; the target was run with the same other words.
fn positions(text: &str) -> UserPositions {
    let leg = |shares| Leg {
        carried: 0x7777,
        shares: word(shares),
    };
    let mut held = UserPositions::new();
    for (token, row) in entries(text) {
        let position = Position {
            borrow: leg(row[0]),
            supply: leg(row[1]),
        };
        held.insert(token, position);
    }
    held
}

fn reserves(text: &str) -> BTreeMap<u64, Reserve> {
    let side = |index: &str| ShareState {
        total_shares: 1,
        mint_cap: 2,
        user_mint_cap: 3,
        index: word(index),
    };
    let reserve = |row: Vec<&str>| Reserve {
        ltv: (row[0] != "-").then(|| word(row[0])),
        oracle_px: word(row[1]),
        balances: [4, 5, 6],
        min_oracle_px: 7,
        max_oracle_px: 8,
        borrow_state: side(row[2]),
        supply_state: side(row[3]),
        rate_curve: [9, 10, 11, 12],
        last_accrual: [13, 14, 15],
    };
    entries(text)
        .map(|(token, row)| (token, reserve(row)))
        .collect()
}

/// Addresses are listed in hexadecimal without leading zeros.
fn address(text: &str) -> [u8; 20] {
    let text = format!("{text:0>40}");
    std::array::from_fn(|at| u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap())
}

#[test]
fn scans_match_the_target() {
    let mut results = BTreeMap::<&str, usize>::new();
    for line in include_str!("data/liquidation_scan.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let accounts = f[1].split(';').filter(|row| *row != "none").map(|row| {
            let (user, held) = row.split_once('=').unwrap();
            (address(user), positions(held))
        });
        let found = liquidation_scan(&accounts.collect(), &reserves(f[2]), &tokens(f[0]));
        let want = match f[3].split_once(':') {
            Some(("ok", list)) => Ok(list
                .split(' ')
                .filter(|row| *row != "-")
                .map(|row| (address(&row[1..]), row.starts_with('+')))
                .collect::<BTreeMap<_, _>>()),
            Some(("panic", "unwrap")) => Err(None),
            _ => Err(Some(word(f[3]) as u8)),
        };
        let found = found.map_err(|stop| match stop {
            WithdrawStop::Status(status) => Some(status),
            WithdrawStop::Fault(fault) => {
                assert!(matches!(fault, LegFault::Metadata(_)), "{line}");
                None
            }
        });
        assert_eq!(found, want, "{line}");
        *results.entry(f[3].split(':').next().unwrap()).or_default() += 1;
    }
    println!("{results:?}");
    assert_eq!(results.values().sum::<usize>(), 241);
}

#[test]
fn marks_match_the_target() {
    let mut count = 0;
    for line in include_str!("data/liquidator_short.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let mut switches = Switches {
            enabled: true,
            short: f[0] == "1",
        };
        let held = positions(f[3]);
        let result = mark_liquidator(
            &mut switches,
            word(f[1]),
            &held,
            &reserves(f[4]),
            &tokens(f[2]),
        );
        let result = match result {
            Ok(()) => format!("{}/{}", switches.enabled as u8, switches.short as u8),
            Err(MarkFault::Signed) => "panic:signed".into(),
            Err(MarkFault::Value(LegFault::Metadata(_))) => "panic:unwrap".into(),
            Err(fault) => panic!("{fault:?}: {line}"),
        };
        assert_eq!(result, f[5], "{line}");
        count += 1;
    }
    assert_eq!(count, 350);
}
