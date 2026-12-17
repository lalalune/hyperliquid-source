//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-backstop-withdrawal/verify.py.

use std::collections::BTreeMap;

use exchange::backstop_withdrawal::*;
use exchange::bole_position::{Leg, LegFault, Position, UserPositions};
use exchange::reserve_config::{Reserve, ShareState};
use exchange::set_bole::SYSTEM_USER;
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

fn tokens(text: &str) -> Vec<TokenDecimals> {
    let decimals = |(_, row): (u64, Vec<&str>)| TokenDecimals {
        sz_decimals: row[0].parse().unwrap(),
        wei_decimals: row[1].parse().unwrap(),
    };
    entries(text).map(decimals).collect()
}

fn position(row: &[&str]) -> Position {
    let leg = |at: usize| Leg {
        carried: word(row[at]),
        shares: word(row[at + 1]),
    };
    Position {
        borrow: leg(0),
        supply: leg(2),
    }
}

fn positions(text: &str) -> UserPositions {
    let mut held = UserPositions::new();
    for (token, row) in entries(text) {
        held.insert(token, position(&row));
    }
    held
}

fn reserve(row: &[&str]) -> Reserve {
    let ltv = (row[0] != "-").then(|| word(row[0]));
    let f: Vec<_> = row[1..].iter().map(|text| word(text)).collect();
    // The target was run with other values in the fields that stay as they are.
    let side = |total_shares, index| ShareState {
        total_shares,
        mint_cap: 21,
        user_mint_cap: 22,
        index,
    };
    Reserve {
        ltv,
        oracle_px: f[0],
        balances: [f[1], f[2], f[3]],
        min_oracle_px: 23,
        max_oracle_px: 24,
        borrow_state: side(f[4], f[5]),
        supply_state: side(f[6], f[7]),
        rate_curve: [f[8], f[9], f[10], f[11]],
        last_accrual: [f[12] as u32, f[13] as u32, f[14] as u32],
    }
}

fn reserves(text: &str) -> BTreeMap<u64, Reserve> {
    entries(text)
        .map(|(token, row)| (token, reserve(&row)))
        .collect()
}

fn stop(stop: WithdrawStop) -> String {
    match stop {
        WithdrawStop::Status(status) => status.to_string(),
        WithdrawStop::Fault(LegFault::Metadata(_)) => "panic:unwrap".into(),
        WithdrawStop::Fault(LegFault::ZeroOraclePrice) => "panic:zero price".into(),
    }
}

#[test]
fn account_values_match_the_target() {
    let mut count = 0;
    for line in include_str!("data/backstop_account_values.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let unweighted = (f[3] != "-").then(|| word(f[3]));
        let value = account_value(&positions(f[1]), &reserves(f[2]), &tokens(f[0]), unweighted);
        let value = value.map_or_else(stop, |value| {
            let [first, second, third] = value.weighted;
            let words = [
                value.borrowed,
                value.collateral,
                first,
                second,
                third,
                value.other,
            ];
            format!("ok:{}", words.map(|word| word.to_string()).join("/"))
        });
        assert_eq!(value, f[4], "{line}");
        count += 1;
    }
    assert_eq!(count, 502);
}

#[test]
fn withdrawals_match_the_target() {
    let mut results = BTreeMap::<String, usize>::new();
    for line in include_str!("data/backstop_withdrawals.tsv")
        .lines()
        .skip(1)
    {
        let f: Vec<_> = line.split('\t').collect();
        let (token, tokens) = (word(f[0]), tokens(f[2]));
        let amount = (f[1] != "max").then(|| word(f[1]));
        let other = ([0xaa; 20], positions("1:5/6/7/8"));
        let mut users = BTreeMap::from([other]);
        if f[3] != "none" {
            users.insert(SYSTEM_USER, positions(f[3]));
        }
        let mut reserves = reserves(f[4]);
        let (mut reserves_after, mut users_after) = (reserves.clone(), users.clone());
        let now: Vec<u32> = f[5].split('/').map(|text| text.parse().unwrap()).collect();

        let result = withdraw(
            &mut reserves,
            &mut users,
            &SYSTEM_USER,
            token,
            amount,
            &tokens,
            now.try_into().unwrap(),
            word(f[6]),
        );
        let credited = result.unwrap_or_default();
        let result = result.map_or_else(stop, |_| "17".into());
        assert_eq!(result, f[8], "{line}");
        // The credit is token:amount:price; the price is not looked up here.
        let credit = (f[9] != "-").then(|| f[9].split(':').map(word).collect::<Vec<_>>());
        assert_eq!(credited, credit.as_ref().map(|credit| credit[1]), "{line}");
        assert!(credit.is_none_or(|credit| credit[0] == token), "{line}");
        if !matches!(f[10], "=" | "-") {
            let row: Vec<_> = f[10].split('/').collect();
            reserves_after.insert(token, reserve(&row));
        }
        if !matches!(f[11], "=" | "-") {
            let row: Vec<_> = f[11].split('/').collect();
            let held = users_after.get_mut(&SYSTEM_USER).unwrap();
            *held.get_mut(&token).unwrap() = position(&row);
        }
        assert_eq!(reserves, reserves_after, "{line}");
        assert_eq!(users, users_after, "{line}");
        *results.entry(result).or_default() += 1;
    }
    println!("{results:?}");
    assert_eq!(results.values().sum::<usize>(), 940);
}
