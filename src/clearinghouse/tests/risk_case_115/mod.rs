//! The text form of a clearinghouse in the `RE-007-node115-i3916-*` vectors.

// Each test uses a part of this.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::fmt::Display;

use clearinghouse::auto_deleverage::AdlOutcome;
use clearinghouse::backstop_takeover::{BackstopPlan, TakeoverError};
use clearinghouse::oracle_close::{
    ClearinghouseFault, OpenOrderAssetRow, OpenOrderUserLedger, OraclePriceRow, PerpAssetMeta, PerpClearinghouseState,
    PerpPosition, PerpUserAccount, TradeMarginTable, TradeTierRow,
};
use clearinghouse::Address;

pub struct Words<'a>(pub std::str::SplitWhitespace<'a>);

impl Words<'_> {
    pub fn next<T: TryFrom<i128>>(&mut self) -> T {
        let word: i128 = self.0.next().expect("a word").parse().expect("a number");
        T::try_from(word).ok().expect("in range")
    }

    pub fn user(&mut self) -> Address {
        [self.next(); 20]
    }

    pub fn list<T>(&mut self, mut item: impl FnMut(&mut Self) -> T) -> Vec<T> {
        let count: usize = self.next();
        (0..count).map(|_| item(self)).collect()
    }
}

pub struct Case {
    pub ch: PerpClearinghouseState,
    pub adl_shortfall_remaining: u64,
    pub next_id: u64,
    pub plan: BackstopPlan,
    pub user: Address,
    pub isolated: Option<u64>,
}

/// A line that holds nothing else.
pub fn case(line: &str) -> Case {
    let mut w = Words(line.split_whitespace());
    let case = read_case(&mut w);
    assert!(w.0.next().is_none(), "words left over");
    case
}

pub fn read_case(w: &mut Words<'_>) -> Case {
    let mut ch = PerpClearinghouseState { dex_id: w.next(), max_cross_leverage: w.next(), ..Default::default() };
    ch.is_main_dex = ch.dex_id == 0;
    ch.asset_metas = w.list(|w| PerpAssetMeta { margin_table_id: w.next(), only_isolated: w.next::<u8>() != 0 });
    ch.oracle_rows = w.list(|w| OraclePriceRow::with_mark(w.next()));
    ch.margin_tables.custom = w
        .list(|w| {
            let id = w.next();
            let tiers = w.list(|w| {
                let (lower_bound, max_leverage, maintenance_deduction) = (w.next(), w.next(), w.next());
                TradeTierRow { lower_bound, cap: None, maintenance_deduction, max_leverage }
            });
            (id, TradeMarginTable { tiers })
        })
        .into_iter()
        .collect();
    ch.accounts = w
        .list(|w| {
            let (user, cross_balance) = (w.user(), w.next());
            let positions = w.list(|w| {
                let asset = w.next();
                let is_isolated = w.next::<u8>() != 0;
                let position = PerpPosition {
                    is_isolated,
                    leverage: w.next(),
                    raw_usd: w.next(),
                    szi: w.next(),
                    funding_a: w.next(),
                    funding_b: w.next(),
                    funding_c: w.next(),
                    entry_ntl: w.next(),
                    margin_table_id: w.next(),
                };
                (asset, position)
            });
            (user, PerpUserAccount { cross_balance, positions: positions.into_iter().collect() })
        })
        .into_iter()
        .collect();
    ch.open_orders = w
        .list(|w| {
            let (user, aggregate) = (w.user(), w.next());
            let assets = w.list(|w| {
                let row = (w.next(), OpenOrderAssetRow {
                    mark_px: w.next(),
                    side_values: [w.next(), w.next()],
                    side_quantities: [w.next(), w.next()],
                    size: w.next(),
                    leverage: w.next(),
                });
                row
            });
            (user, OpenOrderUserLedger { assets: assets.into_iter().collect(), aggregate })
        })
        .into_iter()
        .collect();
    ch.absolute_sizes = w.list(|w| (w.next(), w.next())).into_iter().collect();
    ch.active_users = w.list(Words::user).into_iter().collect();
    ch.touched_users = w.list(Words::user).into_iter().collect();
    let (adl_shortfall_remaining, next_id) = (w.next(), w.next());
    let plan = BackstopPlan {
        liquidators: w.list(Words::user),
        by_asset: w.list(|w| (w.next(), w.user())).into_iter().collect(),
        fallback: w.user(),
    };
    let user = w.user();
    let isolated = u64::try_from(w.next::<i128>()).ok();
    Case { ch, adl_shortfall_remaining, next_id, plan, user, isolated }
}

pub fn asset_or_none(asset: Option<u64>) -> i128 {
    asset.map_or(-1, i128::from)
}

/// Where the target panics.
pub fn location(fault: &ClearinghouseFault) -> &'static str {
    match fault {
        ClearinghouseFault::OracleIndexOutOfBounds { .. } => "l1/src/clearinghouse/oracle/oracle.rs:433:18",
        ClearinghouseFault::InvalidMarkOrNotionalOverflow => "l1/src/clearinghouse/position.rs:204:57",
        ClearinghouseFault::PerpMetaOutOfBounds { .. } => "l1/src/perp_meta.rs:163:38",
        ClearinghouseFault::UnknownMarginTableId(_) => "l1/src/perp_meta.rs:247:72",
        other => panic!("no target counterpart in the vectors: {other:?}"),
    }
}

pub fn refusal(error: &TakeoverError) -> String {
    match error {
        TakeoverError::NotBelowBackstopMargin { user, isolated } => {
            format!("not-below {} {}", user[0], asset_or_none(*isolated))
        }
        TakeoverError::LiquidatorIsolated { asset } => format!("isolated {asset}"),
        TakeoverError::LiquidatorUnderwater => "underwater".into(),
        TakeoverError::Fault(fault) => format!("panic {}", location(fault)),
    }
}

pub fn push(out: &mut String, value: impl Display) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(&value.to_string());
}

pub fn push_state(out: &mut String, c: &Case, saturated: bool) {
    push(out, format_args!("saturated {}", u8::from(saturated)));
    push(out, format_args!("accounts {}", c.ch.accounts.len()));
    for (user, a) in &c.ch.accounts {
        push(out, format_args!("{} {} {}", user[0], a.cross_balance, a.nonzero_position_count()));
        push(out, a.positions.len());
        for (asset, p) in &a.positions {
            push(out, format_args!("{asset} {} {}", u8::from(p.is_isolated), p.leverage));
            push(out, format_args!("{} {}", if p.is_isolated { p.raw_usd } else { 0 }, p.szi));
            push(out, format_args!("{} {} {}", p.funding_a, p.funding_b, p.funding_c));
            push(out, format_args!("{} {}", p.entry_ntl, p.margin_table_id));
        }
    }
    push(out, format_args!("orders {}", c.ch.open_orders.len()));
    for (user, ledger) in &c.ch.open_orders {
        push(out, format_args!("{} {} {}", user[0], ledger.aggregate, ledger.assets.len()));
        for (asset, row) in &ledger.assets {
            push(out, format_args!("{asset} {} {}", row.size, row.leverage));
        }
    }
    push(out, format_args!("open-interest {}", c.ch.absolute_sizes.len()));
    for (asset, size) in &c.ch.absolute_sizes {
        push(out, format_args!("{asset} {size}"));
    }
    for (name, users) in [("active", &c.ch.active_users), ("touched", &c.ch.touched_users)] {
        push(out, format_args!("{name} {}", users.len()));
        users.iter().for_each(|user| push(out, user[0]));
    }
    push(out, format_args!("adl-shortfall-remaining {} next {}", c.adl_shortfall_remaining, c.next_id));
}

/// The result of `0x446c200` up to its counter; the clearinghouse follows with `push_state`.
pub fn push_deleveraging(out: &mut String, done: &AdlOutcome, collected: &[i64], case: &Case, checked: &BTreeSet<Address>) {
    let trades: Vec<_> = done.trades.iter().flat_map(|(side, made)| made.iter().map(move |t| (side, t))).collect();
    push(out, format_args!("rounds {} trades {}", done.rounds, trades.len()));
    for ((asset, short), t) in trades {
        push(out, format_args!("{asset} {} {}", u8::from(*short), t.id));
        push(out, format_args!("{} {} {} {}", t.buyer[0], t.buyer_szi, t.seller[0], t.seller_szi));
        push(out, format_args!("{} {} {}", t.px, t.size, t.ntl));
        push(out, t.isolated.map_or(-1, i128::from));
    }
    push(out, format_args!("closed {}", done.closed.len()));
    for (asset, users) in &done.closed {
        push(out, format_args!("{asset} {}", users.len()));
        users.iter().for_each(|user| push(out, user[0]));
    }
    push(out, format_args!("collected {}", collected.len()));
    collected.iter().for_each(|v| push(out, v));
    push(out, format_args!("recent {}", case.ch.recent_oi.len()));
    case.ch.recent_oi.iter().for_each(|(asset, v)| push(out, format_args!("{asset} {v}")));
    push(out, format_args!("checked {}", checked.len()));
    checked.iter().for_each(|user| push(out, user[0]));
    push(out, format_args!("id {}", case.next_id));
}
