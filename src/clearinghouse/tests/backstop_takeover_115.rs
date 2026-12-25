//! Every whole call of `0x4473d10` interpreted from node #115's bytes, against
//! `clearinghouse::backstop_takeover`. The lines come from
//! `research/work-items/RE-007-node115-i3916-backstop-takeover`: name | inputs | what the target left.

mod risk_case_115;

use std::collections::{BTreeMap, BTreeSet};

use clearinghouse::backstop_takeover::{backstop_takeover, TakeoverError};
use clearinghouse::oracle_close::{ClearinghouseFault, PerpClearinghouseState};
use risk_case_115::{case, push, push_state, Case};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-backstop-takeover/vectors.txt"
);

fn asset_or_none(asset: Option<u64>) -> i128 {
    asset.map_or(-1, i128::from)
}

fn location(fault: &ClearinghouseFault) -> &'static str {
    match fault {
        ClearinghouseFault::OracleIndexOutOfBounds { .. } => "l1/src/clearinghouse/oracle/oracle.rs:433:18",
        ClearinghouseFault::InvalidMarkOrNotionalOverflow => "l1/src/clearinghouse/position.rs:204:57",
        ClearinghouseFault::PerpMetaOutOfBounds { .. } => "l1/src/perp_meta.rs:163:38",
        ClearinghouseFault::UnknownMarginTableId(_) => "l1/src/perp_meta.rs:247:72",
        other => panic!("no target counterpart in the vectors: {other:?}"),
    }
}

fn outcome(mut c: Case) -> String {
    let mut diags = Vec::new();
    let result = backstop_takeover(
        &mut c.ch, &mut c.next_id, &mut c.adl_shortfall_remaining, &c.user, c.isolated, &c.plan, &mut diags,
    );
    let mut out = String::new();
    match result {
        Err(TakeoverError::Fault(fault)) => return format!("panic {}", location(&fault)),
        Err(TakeoverError::NotBelowBackstopMargin { user, isolated }) => {
            out = format!("not-below {} {}", user[0], asset_or_none(isolated));
        }
        Err(TakeoverError::LiquidatorIsolated { asset }) => out = format!("isolated {asset}"),
        Err(TakeoverError::LiquidatorUnderwater) => out.push_str("underwater"),
        Ok(records) => {
            out = format!("ok {}", records.len());
            for r in records {
                push(&mut out, asset_or_none(r.isolated));
                push(&mut out, format_args!("{} {} {}", r.id, r.total_ntl, r.account_value));
                push(&mut out, format_args!("{} {} {}", r.liquidator[0], r.user[0], r.taken.len()));
                for t in r.taken {
                    push(&mut out, format_args!("{} {} {}", t.asset, t.szi, t.ntl));
                }
            }
        }
    }
    push_state(&mut out, &c, !diags.is_empty());
    out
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
    let mut kinds = BTreeMap::new();
    for (name, input, expected) in lines() {
        *kinds.entry(expected.split(' ').next().unwrap()).or_insert(0) += 1;
        let got = outcome(case(input));
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    assert!(differing.is_empty(), "{} differ:\n{}", differing.len(), differing.join("\n"));
    let expected = BTreeSet::from(["isolated", "not-below", "ok", "panic", "underwater"]);
    assert_eq!(kinds.keys().copied().collect::<BTreeSet<_>>(), expected);
    println!("{kinds:?}");
}

/// The value of every account at the mark price, and the net size of every asset.
fn totals(ch: &PerpClearinghouseState) -> (i128, BTreeMap<u64, i128>) {
    let mut value = 0;
    let mut sizes = BTreeMap::new();
    for account in ch.accounts.values() {
        value += i128::from(account.cross_balance);
        for (&asset, p) in &account.positions {
            let mark = ch.oracle_rows[(asset % 10_000) as usize].mark_px;
            value += i128::from(p.szi) * i128::from(mark);
            value += if p.is_isolated { i128::from(p.raw_usd) } else { 0 };
            *sizes.entry(asset).or_insert(0) += i128::from(p.szi);
        }
    }
    sizes.retain(|_, size| *size != 0);
    (value, sizes)
}

/// A takeover that saturates nothing, and does not route an account to itself, creates and
/// destroys neither value nor size, unless every cross position is marked at zero: then no
/// position has a share, and the account's sizes are closed without anyone taking them.
#[test]
fn takeovers_conserve_value_and_size() {
    let mut checked = 0;
    for (name, input, expected) in lines() {
        if !expected.starts_with("ok") || !expected.contains("saturated 0") {
            continue;
        }
        let mut c = case(input);
        if c.plan.fallback == c.user || c.plan.by_asset.values().any(|u| *u == c.user) {
            continue;
        }
        let before = totals(&c.ch);
        backstop_takeover(
            &mut c.ch, &mut c.next_id, &mut c.adl_shortfall_remaining, &c.user, c.isolated, &c.plan, &mut Vec::new(),
        )
        .unwrap();
        let after = totals(&c.ch);
        if name == "price zero" {
            assert_eq!(before.1, BTreeMap::from([(0, 97), (1, -50)]));
            assert_eq!(after, (before.0, BTreeMap::from([(0, -3)])));
            continue;
        }
        assert_eq!(after, before, "{name}");
        checked += 1;
    }
    assert!(checked > 150, "{checked}");
}
