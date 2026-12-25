//! Every whole call of `0x446c200` interpreted from node #115's bytes, against
//! `clearinghouse::auto_deleverage`. The lines come from
//! `research/work-items/RE-007-node115-i3916-adl-whole-call`: name | inputs | what the target left.

// Only the fields that this call reads are used here.
#[allow(dead_code)]
mod risk_case_115;

use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::auto_deleverage::{auto_deleverage, AdlFault, AdlInput, AdlOutcome};
use clearinghouse::oracle_close::{ClearinghouseFault, OraclePriceRow};
use clearinghouse::Address;
use risk_case_115::{push, push_state, read_case, Case, Words};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-adl-whole-call/vectors.txt"
);

struct Run {
    case: Case,
    checked: BTreeSet<Address>,
    collected: Vec<i64>,
    saturated: bool,
    result: Result<AdlOutcome, AdlFault>,
}

fn run(line: &str) -> Run {
    let mut w = Words(line.split_whitespace());
    let mut case = read_case(&mut w);
    let enabled = w.next::<u8>() != 0;
    let prices = w.list(|w| OraclePriceRow::with_mark(w.next()));
    let immediate = w.list(Words::user).into_iter().collect();
    let mut checked: BTreeSet<Address> = w.list(Words::user).into_iter().collect();
    assert!(w.0.next().is_none(), "words left over");
    let input = AdlInput {
        prices,
        immediate: &immediate,
        enabled,
        adl_shortfall_remaining: case.adl_shortfall_remaining,
    };
    let (mut collected, mut diags) = (Vec::new(), Vec::new());
    let result = auto_deleverage(
        &mut case.ch, input, &mut checked, &mut case.next_id, |_, v| collected.push(v), &mut diags,
    );
    Run { case, checked, collected, saturated: !diags.is_empty(), result }
}

fn location(fault: AdlFault) -> &'static str {
    match fault {
        AdlFault::NoCounterparty => "l1/src/clearinghouse/clearinghouse.rs:1832:56",
        AdlFault::Notional => "l1/src/clearinghouse/clearinghouse.rs:1903:96",
        AdlFault::State(ClearinghouseFault::OracleIndexOutOfBounds { .. }) => "l1/src/clearinghouse/oracle/oracle.rs:433:18",
        AdlFault::State(ClearinghouseFault::PositionApplyRejected) => "l1/src/clearinghouse/clearinghouse.rs:1537:109",
        other => panic!("no target counterpart in the vectors: {other:?}"),
    }
}

fn outcome(line: &str) -> String {
    let Run { case, checked, collected, saturated, result } = run(line);
    let done = match result {
        Err(fault) => return format!("panic {}", location(fault)),
        Ok(done) => done,
    };
    let trades: Vec<_> = done.trades.iter().flat_map(|(side, made)| made.iter().map(move |t| (side, t))).collect();
    let mut out = format!("rounds {} trades {}", done.rounds, trades.len());
    for ((asset, short), t) in trades {
        push(&mut out, format_args!("{asset} {} {}", u8::from(*short), t.id));
        push(&mut out, format_args!("{} {} {} {}", t.buyer[0], t.buyer_szi, t.seller[0], t.seller_szi));
        push(&mut out, format_args!("{} {} {}", t.px, t.size, t.ntl));
        push(&mut out, t.isolated.map_or(-1, i128::from));
    }
    push(&mut out, format_args!("closed {}", done.closed.len()));
    for (asset, users) in &done.closed {
        push(&mut out, format_args!("{asset} {}", users.len()));
        users.iter().for_each(|user| push(&mut out, user[0]));
    }
    push(&mut out, format_args!("collected {}", collected.len()));
    collected.iter().for_each(|v| push(&mut out, v));
    push(&mut out, format_args!("recent {}", case.ch.recent_oi.len()));
    case.ch.recent_oi.iter().for_each(|(asset, v)| push(&mut out, format_args!("{asset} {v}")));
    push(&mut out, format_args!("checked {}", checked.len()));
    checked.iter().for_each(|user| push(&mut out, user[0]));
    push(&mut out, format_args!("id {}", case.next_id));
    // The counter of the takeover has no part in this call.
    push_state(&mut out, &Case { next_id: next_in(line), ..case }, saturated);
    out
}

fn next_in(line: &str) -> u64 {
    read_case(&mut Words(line.split_whitespace())).next_id
}

fn lines() -> impl Iterator<Item = (&'static str, &'static str, &'static str)> {
    VECTORS.lines().map(|line| {
        let mut parts = line.split('|');
        let mut part = || parts.next().expect("three parts");
        (part(), part(), part())
    })
}

#[test]
fn every_interpreted_call_is_reproduced() {
    let mut differing = Vec::new();
    for (name, input, expected) in lines() {
        let got = outcome(input);
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    let count = lines().count();
    assert!(differing.is_empty(), "{} of {count} differ:\n{}", differing.len(), differing.join("\n"));
}

/// Trades move cash and size between accounts and create neither: with what is collected, cash plus
/// isolated balances changes only by rounding-free trade notionals, which cancel.
#[test]
fn deleveraging_conserves_balances_and_size() {
    let mut checked = 0;
    for (name, input, expected) in lines() {
        if expected.starts_with("panic") || !expected.contains("saturated 0") {
            continue;
        }
        let totals = |case: &Case| {
            let mut cash = 0i128;
            let mut sizes = BTreeMap::new();
            for account in case.ch.accounts.values() {
                cash += i128::from(account.cross_balance);
                for (&asset, p) in &account.positions {
                    cash += if p.is_isolated { i128::from(p.raw_usd) } else { 0 };
                    *sizes.entry(asset).or_insert(0) += i128::from(p.szi);
                }
            }
            sizes.retain(|_, size| *size != 0);
            (cash, sizes)
        };
        let before = totals(&read_case(&mut Words(input.split_whitespace())));
        let run = run(input);
        let mut after = totals(&run.case);
        after.0 += run.collected.iter().map(|&v| i128::from(v)).sum::<i128>();
        assert_eq!(after, before, "{name}");
        checked += 1;
    }
    assert!(checked > 250, "{checked}");
}
