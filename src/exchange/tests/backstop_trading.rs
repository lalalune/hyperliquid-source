//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-backstop-trading/verify.py.

use std::collections::BTreeMap;

use exchange::backstop_trading::*;
use exchange::bole_position::{Leg, Position, UserPositions};
use exchange::reserve_config::{Reserve, ShareState};
use exchange::token_scaling::TokenDecimals;

fn word(text: &str) -> u64 {
    text.parse().unwrap()
}

/// `key:value/value` entries.
fn entries(text: &str) -> impl Iterator<Item = (u64, Vec<u64>)> + '_ {
    let empty = matches!(text, "-" | "none");
    text.split(' ').filter(move |_| !empty).map(|entry| {
        let (key, values) = entry.split_once(':').unwrap();
        (word(key), values.split('/').map(word).collect())
    })
}

/// Records the steps. A withdrawal adds to an existing balance, as the hook of the verifier does.
struct Account {
    balances: BTreeMap<u64, u64>,
    refused: Option<(u64, u8)>,
    actions: Vec<String>,
}

impl BackstopAccount for Account {
    fn balance(&self, token: u64) -> u64 {
        self.balances.get(&token).copied().unwrap_or(0)
    }

    fn withdraw(&mut self, token: u64) -> Result<(), u8> {
        self.actions.push(format!("w{token}"));
        if let Some(total) = self.balances.get_mut(&token) {
            *total = total.saturating_add(1000 + token);
        }
        match self.refused {
            Some((refused, status)) if refused == token => Err(status),
            _ => Ok(()),
        }
    }

    fn trade(&mut self, token: u64, sell: bool, amount: u64) {
        let side = if sell { 's' } else { 'b' };
        self.actions.push(format!("{side}{token}:{amount}"));
    }
}

#[test]
fn trades_match_the_target() {
    let mut results = BTreeMap::<String, usize>::new();
    for line in include_str!("data/backstop_trading.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let decimals = |row: &str| {
            let (size, wei) = row.split_once('/').unwrap();
            TokenDecimals {
                sz_decimals: size.parse().unwrap(),
                wei_decimals: wei.parse().unwrap(),
            }
        };
        let tokens: Vec<_> = f[1]
            .split(' ')
            .filter(|r| *r != "-")
            .map(decimals)
            .collect();
        let mut positions = UserPositions::new();
        for (token, shares) in entries(f[2]) {
            let leg = |shares| Leg { carried: 0, shares };
            let position = Position {
                borrow: leg(shares[0]),
                supply: leg(shares[1]),
            };
            positions.insert(token, position);
        }
        let side = |index| ShareState {
            total_shares: 0,
            mint_cap: 0,
            user_mint_cap: 0,
            index,
        };
        let reserve = |(token, row): (u64, Vec<u64>)| {
            let reserve = Reserve {
                ltv: None,
                oracle_px: row[0],
                balances: [row[1], 0, 0],
                min_oracle_px: 0,
                max_oracle_px: 0,
                borrow_state: side(row[2]),
                supply_state: side(row[3]),
                rate_curve: [0; 4],
                last_accrual: [0; 3],
            };
            (token, reserve)
        };
        let reserves = entries(f[3]).map(reserve).collect();
        let mut account = Account {
            balances: entries(f[4])
                .map(|(token, total)| (token, total[0]))
                .collect(),
            refused: f[5]
                .split_once(':')
                .map(|(t, s)| (word(t), s.parse().unwrap())),
            actions: Vec::new(),
        };
        // The switch is a byte; only 1 turns trading on.
        let result = trade_backstop(f[0] == "1", &positions, &reserves, &tokens, &mut account);
        let result = match result {
            Ok(()) => "17".into(),
            Err(BackstopStop::Status(status)) => status.to_string(),
            Err(BackstopStop::Metadata(_)) => "panic:unwrap".into(),
        };
        assert_eq!(result, f[6], "{line}");
        let actions = match account.actions.join(" ") {
            none if none.is_empty() => "-".into(),
            some => some,
        };
        assert_eq!(actions, f[7], "{line}");
        *results.entry(result).or_default() += 1;
    }
    println!("{results:?}");
}
