//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-backstop-repayment/verify.py.

use std::collections::BTreeMap;

use exchange::backstop_repayment::{Pool, SpotWallet};
use exchange::bole_position::{Leg, Position, UserPositions};
use exchange::liquidation_step::Accounts;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::set_bole::SYSTEM_USER;
use exchange::token_scaling::TokenDecimals;

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

/// `key:a/b/c` entries.
fn rows(text: &str) -> impl Iterator<Item = (u64, Vec<&str>)> {
    let entries = text.split(' ').filter(|row| *row != "-" && *row != "none");
    entries.map(|row| {
        let (key, row) = row.split_once(':').unwrap();
        (number(key), row.split('/').collect())
    })
}

fn held(text: &str) -> Accounts {
    let mut positions = UserPositions::new();
    for (token, row) in rows(text) {
        let leg = |at: usize| Leg {
            carried: number(row[at]),
            shares: number(row[at + 1]),
        };
        let position = Position {
            borrow: leg(0),
            supply: leg(2),
        };
        positions.insert(token, position);
    }
    let user = (text != "none").then_some((SYSTEM_USER, positions));
    user.into_iter().collect()
}

/// The fields of `PLAIN` in verify.py with its clock.
const PLAIN: &str = "50000000000000/100000/100000000000000/0/0/0/0/\
    30000000000000/1/2/100000000000000/\
    100000000000000/100000000000000000/10000000000000000/100000000000000/\
    0/100000000000000/5000000000000/80000000000000/16602608/2000/700000000";

/// Only fields that differ from those in `default` are written.
fn reserves<'a>(
    text: &'a str,
    default: impl Fn(u64) -> Vec<&'a str>,
) -> BTreeMap<u64, Vec<&'a str>> {
    let reserve = |(token, row): (u64, Vec<&'a str>)| {
        let both = row.into_iter().zip(default(token));
        let row = both.map(|(field, default)| if field.is_empty() { default } else { field });
        (token, row.collect())
    };
    rows(text).map(reserve).collect()
}

fn reserve(row: &[&str]) -> Reserve {
    let w = |at: usize| number(row[at]);
    let side = |at| ShareState {
        total_shares: w(at),
        mint_cap: w(at + 1),
        user_mint_cap: w(at + 2),
        index: w(at + 3),
    };
    Reserve {
        ltv: (row[0] != "-").then(|| w(0)),
        oracle_px: w(1),
        balances: [2, 3, 4].map(w),
        min_oracle_px: w(5),
        max_oracle_px: w(6),
        borrow_state: side(7),
        supply_state: side(11),
        rate_curve: [15, 16, 17, 18].map(w),
        last_accrual: [19, 20, 21].map(|at| number(row[at])),
    }
}

fn read(rows: &BTreeMap<u64, Vec<&str>>) -> BTreeMap<u64, Reserve> {
    let read = |(token, row): (&u64, &Vec<&str>)| (*token, reserve(row));
    rows.iter().map(read).collect()
}

#[derive(Default)]
struct Wallet {
    /// Total and hold.
    balances: BTreeMap<u64, [u64; 2]>,
    calls: Vec<String>,
}

impl SpotWallet for Wallet {
    fn available(&self, token: u64) -> u64 {
        let [total, hold] = self.balances.get(&token).copied().unwrap_or_default();
        total.saturating_sub(hold)
    }

    fn debit(&mut self, token: u64, amount: u64) {
        self.calls.push(format!("debit:{token}:{amount}"));
        self.balances.get_mut(&token).unwrap()[0] -= amount;
    }

    fn count_move(&mut self, token: u64) {
        self.calls.push(format!("move:{token}"));
    }
}

/// Whether the target finished.
fn check(line: &str) -> bool {
    let f: Vec<_> = line.split('\t').collect();
    let decimals = |row: &str| {
        let (size, wei) = row.split_once('/').unwrap();
        TokenDecimals {
            sz_decimals: number(size),
            wei_decimals: number(wei),
        }
    };
    let tokens: Vec<_> = f[1].split(' ').map(decimals).collect();
    let before = reserves(f[4], |_| PLAIN.split('/').collect());
    let (mut accounts, mut pools) = (held(f[2]), read(&before));
    let balance = |(token, row): (u64, Vec<&str>)| (token, [0, 1].map(|at| number(row[at])));
    let mut wallet = Wallet {
        balances: rows(f[3]).map(balance).collect(),
        ..Default::default()
    };
    let now: Vec<u32> = f[5].split('/').map(number).collect();
    let mut pool = Pool {
        enabled: f[0] == "1",
        reserves: &mut pools,
        accounts: &mut accounts,
        fee_rate: number(f[6]),
        tokens: &tokens,
        now: now.try_into().unwrap(),
    };
    let found = pool.deposit_all(&mut wallet);
    if f[7].starts_with("panic:") {
        assert!(found.is_err(), "{line}");
        return false;
    }
    let refused: Vec<_> = found.unwrap().iter().map(u8::to_string).collect();
    assert_eq!(wallet.calls.join(" "), f[7].trim_matches('-'), "{line}");
    assert_eq!(refused.join(" "), f[8].trim_matches('-'), "{line}");
    let mut expected = before.clone();
    expected.extend(reserves(f[9], |token| before[&token].clone()));
    assert_eq!(pools, read(&expected), "{line}");
    let after = if f[10] == "=" { f[2] } else { f[10] };
    assert!(accounts == held(after), "{line}");
    true
}

#[test]
fn passes_match_the_target() {
    let rows = include_str!("data/backstop_repayment.tsv").lines().skip(1);
    let finished: Vec<_> = rows.map(check).collect();
    let panics = finished.iter().filter(|finished| !**finished).count();
    assert_eq!((finished.len(), panics), (2069, 16));
}
