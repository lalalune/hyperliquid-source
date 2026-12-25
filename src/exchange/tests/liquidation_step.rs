//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-liquidation-step/verify.py.

use std::collections::BTreeMap;

use exchange::assets::{SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::bole_position::{Leg, Position, UserPositions};
use exchange::liquidation_step::*;
use exchange::liquidation_trades::LiquidationTrade;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::SpotView;
use exchange::set_bole::LiquidatorToken;

const PAIRS: [(u64, u64); 4] = [(1, 0), (2, 0), (3, 0), (5, 0)];

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(' ').filter(|row| *row != "-" && !row.is_empty())
}

fn entries(text: &str) -> impl Iterator<Item = (u64, &str)> {
    words(text).map(|row| {
        let (key, value) = row.split_once(':').unwrap();
        (number(key), value)
    })
}

/// Addresses are written without leading zeros.
fn address(text: &str) -> [u8; 20] {
    let mut user = [0; 20];
    let text = format!("{text:0>40}");
    for (at, byte) in user.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * at..2 * at + 2], 16).unwrap();
    }
    user
}

fn short(user: &[u8; 20]) -> String {
    let text: String = user.iter().map(|byte| format!("{byte:02x}")).collect();
    text.trim_start_matches('0').to_owned()
}

fn accounts(text: &str) -> Accounts {
    let account = |row: &str| {
        let (user, held) = row.split_once('=').unwrap();
        let mut positions = UserPositions::new();
        for row in held.split(',').filter(|row| *row != "-") {
            let (token, row) = row.split_once(':').unwrap();
            let row: Vec<u64> = row.split('/').map(number).collect();
            let leg = |at| Leg {
                carried: row[at],
                shares: row[at + 1],
            };
            let position = Position {
                borrow: leg(0),
                supply: leg(2),
            };
            positions.insert(number(token), position);
        }
        (address(user), positions)
    };
    words(text).map(account).collect()
}

/// LTV, oracle price, borrow index and supply index.
fn reserve(text: &str) -> Reserve {
    let row: Vec<&str> = text.split('/').collect();
    let side = |index: &str| ShareState {
        total_shares: 1,
        mint_cap: 2,
        user_mint_cap: 3,
        index: number(index),
    };
    Reserve {
        ltv: (row[0] != "-").then(|| number(row[0])),
        oracle_px: number(row[1]),
        balances: [4, 5, 6],
        min_oracle_px: 7,
        max_oracle_px: 8,
        borrow_state: side(row[2]),
        supply_state: side(row[3]),
        rate_curve: [9, 10, 11, 12],
        last_accrual: [13, 14, 15],
    }
}

fn shown_counts(counts: &LiquidationCounts) -> String {
    let group = |g: &Outcomes| [g.planned, g.healthy, g.recovered, g.confirmed, g.remained];
    let mut all = vec![counts.checks, counts.cancellations];
    all.extend(group(&counts.part));
    all.extend(group(&counts.everything));
    all.iter().map(u64::to_string).collect::<Vec<_>>().join("/")
}

struct Checked {
    mode: u8,
    at_risk: [bool; 2],
    /// The account whose debt in token 0 changes when the orders are removed.
    change: Option<([u8; 20], u64)>,
}

struct Host {
    exempt: u8,
    checked: BTreeMap<[u8; 20], Checked>,
    asked: BTreeMap<[u8; 20], usize>,
    calls: Vec<String>,
}

impl LiquidationHost for Host {
    fn is_checked(&self, user: &[u8; 20]) -> bool {
        let mode = self.checked.get(user).map_or(1, |row| row.mode);
        mode == 4 && self.exempt & 1 == 0
    }

    fn perps_at_risk(&mut self, user: &[u8; 20]) -> bool {
        self.calls.push(format!("margin:{}", short(user)));
        let asked = self.asked.entry(*user).or_default();
        *asked += 1;
        self.checked[user].at_risk[*asked - 1]
    }

    fn cancel_orders(&mut self, user: &[u8; 20], accounts: &mut Accounts) {
        self.calls.push(format!("cancel:{}", short(user)));
        if let Some((user, debt)) = self.checked[user].change {
            let account = accounts.get_mut(&user).unwrap();
            account.get_mut(&0).unwrap().borrow.shares = debt;
        }
    }

    fn settle(&mut self, user: &[u8; 20], trades: &[LiquidationTrade], part: bool) {
        let shown = trades.iter().map(|trade| {
            let LiquidationTrade {
                pair,
                size,
                px,
                value,
                oracle_px,
                order,
            } = trade;
            format!("{pair}:{size}:{px}:{value}:{oracle_px}:{order}")
        });
        let shown = shown.collect::<Vec<_>>().join("+");
        let part = if part { "part" } else { "all" };
        self.calls
            .push(format!("trades:{}:{part}:{shown}", short(user)));
    }
}

fn check(line: &str) -> bool {
    let f: Vec<_> = line.split('\t').collect();
    let (setting, reserves) = f[0].split_once(' ').unwrap();
    let setting: Vec<_> = setting.splitn(4, ':').collect();
    let (mut tokens, mut token_spots) = (Vec::new(), Vec::<Vec<usize>>::new());
    for row in setting[3].split(',') {
        let row: Vec<_> = row.split('/').collect();
        tokens.push(SpotTokenMeta {
            sz_decimals: number(row[0]),
            wei_decimals: number(row[1]),
        });
        let listed = row[2].split('+').filter(|pair| !pair.is_empty());
        token_spots.push(listed.map(number).collect());
    }
    let pair = |(base, quote)| SpotPairMeta {
        base: Token(base),
        quote: Token(quote),
    };
    let meta = SpotMeta::new(PAIRS.map(pair).to_vec(), tokens);
    let spot = SpotView {
        meta: &meta,
        token_spots: &token_spots,
        prices: &BTreeMap::new(),
    };
    let checked = words(f[2]).map(|row| {
        let (user, row) = row.split_once('=').unwrap();
        let row: Vec<_> = row.split(':').collect();
        let change = row[3].split_once('/');
        let checked = Checked {
            mode: number(row[0]),
            at_risk: [row[1] == "1", row[2] == "1"],
            change: change.map(|(user, debt)| (address(user), number(debt))),
        };
        (address(user), checked)
    });
    let mut host = Host {
        exempt: number(setting[1]),
        checked: checked.collect(),
        asked: BTreeMap::new(),
        calls: Vec::new(),
    };
    let cap = |cap| LiquidatorToken {
        cap: Some(number(cap)),
        min_px: 1,
        max_px: 2,
    };
    let market = LiquidationMarket {
        liquidator_tokens: &entries(f[3])
            .map(|(token, row)| (token, cap(row)))
            .collect(),
        reserves: &entries(reserves)
            .map(|(token, row)| (token, reserve(row)))
            .collect(),
        spot: &spot,
        balances: &entries(f[4])
            .map(|(token, row)| (token, number(row)))
            .collect(),
    };
    let counted = number(setting[2]);
    let outcomes = Outcomes {
        planned: counted,
        healthy: counted,
        recovered: counted,
        confirmed: counted,
        remained: counted,
    };
    let mut state = LiquidationState {
        enabled: setting[0] == "1",
        accounts: accounts(f[1]),
        next_order: 70,
        refused: words(f[5]).map(address).collect(),
        total: LiquidationCounts {
            checks: counted,
            cancellations: counted,
            part: outcomes,
            everything: outcomes,
            ..Default::default()
        },
        by_account: BTreeMap::new(),
    };
    let found = liquidate_accounts(&market, &mut state, &mut host);
    if f[6] == "panic:unwrap" {
        assert!(found.is_err(), "{line}");
        return false;
    }
    assert_eq!(found, Ok(()), "{line}");
    let result = format!("{}:{}", u8::from(state.enabled), state.next_order);
    assert_eq!(result, f[6], "{line}");
    assert_eq!(host.calls, words(f[7]).collect::<Vec<_>>(), "{line}");
    assert!(
        state.accounts == accounts(f[8]),
        "{line}\n{:?}",
        state.accounts
    );
    let refused: Vec<_> = state.refused.iter().map(short).collect();
    assert_eq!(refused, words(f[9]).collect::<Vec<_>>(), "{line}");
    assert_eq!(shown_counts(&state.total), f[10], "{line}");
    let by_account = state.by_account.iter();
    let by_account: Vec<_> = by_account
        .map(|(user, counts)| format!("{}={}", short(user), shown_counts(counts)))
        .collect();
    assert_eq!(by_account, words(f[11]).collect::<Vec<_>>(), "{line}");
    true
}

#[test]
fn steps_match_the_target() {
    let rows = include_str!("data/liquidation_step.tsv").lines().skip(1);
    let finished: Vec<_> = rows.map(check).collect();
    let panics = finished.iter().filter(|finished| !**finished).count();
    assert_eq!((finished.len(), panics), (859, 2));
}
