//! Rows interpreted from the node #115 instructions by
//! research/work-items/RE-010-node115-liquidation-trades/verify.py.

use std::collections::BTreeMap;

use exchange::assets::{SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use exchange::bole_position::Leg;
use exchange::liquidation_plan::{LiquidationPlan, Seizure};
use exchange::liquidation_trades::*;
use exchange::reserve_config::{Reserve, ShareState};
use exchange::reserve_vote::SpotView;

fn number<T: std::str::FromStr<Err: std::fmt::Debug>>(text: &str) -> T {
    text.parse().unwrap()
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(' ').filter(|row| !matches!(*row, "-" | "none"))
}

/// `key:value` entries.
fn entries(text: &str) -> impl Iterator<Item = (u64, &str)> {
    words(text).map(|row| {
        let (key, value) = row.split_once(':').unwrap();
        (number(key), value)
    })
}

/// Oracle price and supply index.
fn reserve(text: &str) -> Reserve {
    let (px, index) = text.split_once('/').unwrap();
    let side = |index| ShareState {
        total_shares: 1,
        mint_cap: 2,
        user_mint_cap: 3,
        index,
    };
    Reserve {
        ltv: None,
        oracle_px: number(px),
        balances: [4, 5, 6],
        min_oracle_px: 7,
        max_oracle_px: 8,
        borrow_state: side(9),
        supply_state: side(number(index)),
        rate_curve: [9, 10, 11, 12],
        last_accrual: [13, 14, 15],
    }
}

fn seizure(text: &str) -> Seizure {
    let (shares, price) = text.split_once('/').unwrap();
    Seizure {
        leg: Leg {
            carried: 0x7777,
            shares: number(shares),
        },
        price: f64::from_bits(u64::from_str_radix(price, 16).unwrap()),
    }
}

fn shown(trade: &LiquidationTrade) -> String {
    let LiquidationTrade {
        pair,
        size,
        px,
        value,
        oracle_px,
        order,
    } = trade;
    format!("{pair}:{size}:{px}:{value}:{oracle_px}:{order}")
}

#[test]
fn trades_match_the_target() {
    let mut results = BTreeMap::<&str, usize>::new();
    for line in include_str!("data/liquidation_trades.tsv").lines().skip(1) {
        let f: Vec<_> = line.split('\t').collect();
        let (mut tokens, mut token_spots) = (Vec::new(), Vec::<Vec<usize>>::new());
        for row in words(f[0]) {
            let row: Vec<_> = row.split('/').collect();
            tokens.push(SpotTokenMeta {
                sz_decimals: number(row[0]),
                wei_decimals: number(row[1]),
            });
            let listed = row[2].split(',').filter(|pair| !pair.is_empty());
            token_spots.push(listed.map(number).collect());
        }
        let pairs = words(f[1]).map(|row| {
            let (base, quote) = row.split_once('/').unwrap();
            SpotPairMeta {
                base: Token(number(base)),
                quote: Token(number(quote)),
            }
        });
        let meta = SpotMeta::new(pairs.collect(), tokens);
        let spot = SpotView {
            meta: &meta,
            token_spots: &token_spots,
            prices: &BTreeMap::new(),
        };
        let wei = |text| entries(text).map(|(token, wei)| (token, number(wei)));
        let seized = entries(f[4]).map(|(token, row)| (token, seizure(row)));
        let plan = LiquidationPlan {
            debts: wei(f[2]).collect(),
            supplies: wei(f[3]).collect(),
            seized: (f[4] != "none").then(|| seized.collect()),
            split: BTreeMap::new(),
        };
        let reserves = entries(f[5]).map(|(token, row)| (token, reserve(row)));
        let mut next_order = number(f[6]);
        let found = liquidation_trades(&plan, &reserves.collect(), &spot, &mut next_order);
        let kind = match f[7] {
            "panic:index" | "panic:unwrap" => {
                assert!(found.is_err(), "{line}");
                f[7]
            }
            want => {
                let trades: Vec<_> = found.unwrap().iter().map(shown).collect();
                assert_eq!(
                    trades,
                    words(want)
                        .filter(|row| *row != "stopped")
                        .collect::<Vec<_>>(),
                    "{line}"
                );
                assert_eq!(next_order, number::<u64>(f[8]), "{line}");
                if trades.is_empty() {
                    want
                } else {
                    "trades"
                }
            }
        };
        *results.entry(kind).or_default() += 1;
    }
    let want = [
        ("-", 63),
        ("panic:index", 6),
        ("panic:unwrap", 18),
        ("stopped", 36),
        ("trades", 662),
    ];
    assert_eq!(results, BTreeMap::from(want));
}
