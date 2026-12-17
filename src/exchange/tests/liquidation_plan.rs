//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-liquidation-plan/verify.py.

use std::collections::BTreeMap;

use exchange::backstop_withdrawal::WithdrawStop;
use exchange::bole_position::{Leg, LegFault, Position, UserPositions};
use exchange::liquidation_plan::*;
use exchange::liquidation_transfer::{SplitLeg, SplitPosition};
use exchange::reserve_config::{Reserve, ShareState};
use exchange::set_bole::{LiquidatorToken, SYSTEM_USER};
use exchange::token_scaling::TokenDecimals;

fn word(text: &str) -> u64 {
    text.parse().unwrap()
}

/// `key:value` entries.
fn entries(text: &str) -> impl Iterator<Item = (u64, &str)> {
    let rows = text.split(' ').filter(|row| !matches!(*row, "-" | "none"));
    rows.map(|row| {
        let (key, value) = row.split_once(':').unwrap();
        (word(key), value)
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

fn legs(text: &str) -> Vec<Leg> {
    let words: Vec<u64> = text.split('/').map(word).collect();
    let leg = |pair: &[u64]| Leg {
        carried: pair[0],
        shares: pair[1],
    };
    words.chunks_exact(2).map(leg).collect()
}

fn positions(text: &str) -> Option<UserPositions> {
    let mut held = UserPositions::new();
    for (token, row) in entries(text) {
        let [borrow, supply] = legs(row)[..] else {
            panic!("{row}")
        };
        held.insert(token, Position { borrow, supply });
    }
    (text != "none").then_some(held)
}

/// LTV, oracle price, borrow index and supply index.
fn reserve(text: &str) -> Reserve {
    let row: Vec<&str> = text.split('/').collect();
    let side = |index: &str| ShareState {
        total_shares: 1,
        mint_cap: 2,
        user_mint_cap: 3,
        index: word(index),
    };
    Reserve {
        ltv: (row[0] != "-").then(|| word(row[0])),
        oracle_px: word(row[1]),
        balances: [4, 5, 6],
        min_oracle_px: 7,
        max_oracle_px: 8,
        borrow_state: side(row[2]),
        supply_state: side(row[3]),
        rate_curve: [9, 10, 11, 12],
        last_accrual: [13, 14, 15],
    }
}

/// What is taken, then what is kept, if anything.
fn split(text: &str) -> Option<SplitLeg> {
    let legs = (text != "-").then(|| legs(text))?;
    Some(SplitLeg {
        taken: legs[0],
        kept: legs.get(1).copied(),
    })
}

fn plan(f: &[&str]) -> LiquidationPlan {
    let wei = |text| entries(text).map(|(token, wei)| (token, word(wei)));
    let seized = entries(f[2]).map(|(token, row)| {
        let (leg, price) = row.rsplit_once('/').unwrap();
        let price = f64::from_bits(u64::from_str_radix(price, 16).unwrap());
        let leg = legs(leg)[0];
        (token, Seizure { leg, price })
    });
    let split = entries(f[3]).map(|(token, sides)| {
        let (borrow, supply) = sides.split_once(',').unwrap();
        let position = SplitPosition {
            borrow: split(borrow),
            supply: split(supply),
        };
        (token, position)
    });
    LiquidationPlan {
        debts: wei(f[0]).collect(),
        supplies: wei(f[1]).collect(),
        seized: (f[2] != "none").then(|| seized.collect()),
        split: split.collect(),
    }
}

#[test]
fn plans_match_the_target() {
    let mut results = BTreeMap::<&str, usize>::new();
    for line in include_str!("data/liquidation_plan.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let mut user = [0; 20];
        match f[2] {
            "77" => user[19] = 0x77,
            other => {
                assert_eq!(other, "bb".repeat(20));
                user = SYSTEM_USER;
            }
        }
        let mut users = BTreeMap::from([([0xcc; 20], positions("1:5/6/7/8").unwrap())]);
        for (key, held) in [(user, f[4]), (SYSTEM_USER, f[5])] {
            if let Some(held) = positions(held) {
                users.insert(key, held);
            }
        }
        let balances: BTreeMap<_, _> = entries(f[6]).map(|(key, wei)| (key, word(wei))).collect();
        let caps = entries(f[7]).map(|(token, cap)| {
            let limits = LiquidatorToken {
                cap: (cap != "-").then(|| word(cap)),
                min_px: 1,
                max_px: 2,
            };
            (token, limits)
        });
        let found = plan_liquidation(
            f[0] == "1",
            &caps.collect(),
            &entries(f[8])
                .map(|(key, row)| (key, reserve(row)))
                .collect(),
            &users,
            &user,
            f[1] == "1",
            |token| balances.get(&token).copied().unwrap_or(0),
            &tokens(f[3]),
        );
        match (f[9], found) {
            ("ok", found) => assert_eq!(found, Ok(plan(&f[10..])), "{line}"),
            ("panic:unwrap", Err(WithdrawStop::Fault(LegFault::Metadata(_)))) => {}
            (status, found) => {
                let status = status.parse().unwrap();
                assert_eq!(found, Err(WithdrawStop::Status(status)), "{line}");
            }
        }
        *results.entry(f[9]).or_default() += 1;
    }
    let want = [
        ("0", 12),
        ("11", 6),
        ("14", 68),
        ("15", 12),
        ("3", 10),
        ("7", 33),
        ("8", 8),
        ("9", 18),
        ("ok", 652),
        ("panic:unwrap", 8),
    ];
    assert_eq!(results, BTreeMap::from(want));
}
