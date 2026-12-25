//! The backstop liquidation of a named DEX, `0x2bf6d66..0x2bf73e0`, interpreted from node #115's
//! bytes, against `exchange::takeover_step::named_dex_backstop`. The lines come from
//! `research/work-items/RE-007-node115-i3916-risk-step`: name | inputs | what the target did.

#[path = "../../clearinghouse/tests/risk_case_115/mod.rs"]
mod risk_case_115;

use clearinghouse::backstop_takeover::TakeoverError;
use clearinghouse::Address;
use exchange::takeover_step::{dex_address, liquidation_update, named_dex_backstop, BackstopWords, TakeoverStop};
use risk_case_115::{asset_or_none, push, push_state, read_case, refusal, Words};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-risk-step/backstop-vectors.txt"
);

fn status(error: &TakeoverError) -> u16 {
    match error {
        TakeoverError::NotBelowBackstopMargin { .. } => 0x21,
        TakeoverError::LiquidatorIsolated { .. } => 0x22,
        TakeoverError::LiquidatorUnderwater => 0x23,
        TakeoverError::Fault(_) => unreachable!("it ends the step"),
    }
}

fn outcome(line: &str) -> String {
    let mut w = Words(line.split_whitespace());
    let mut case = read_case(&mut w);
    // The lines have one byte an address, and the DEX's own address starts with 0x40.
    let own = dex_address(case.ch.dex_id);
    let address = |user: Address| if user == [0x40; 20] { own } else { user };
    case.ch.accounts = case.ch.accounts.into_iter().map(|(user, a)| (address(user), a)).collect();
    case.ch.open_orders = case.ch.open_orders.into_iter().map(|(user, o)| (address(user), o)).collect();
    for users in [&mut case.ch.active_users, &mut case.ch.touched_users] {
        *users = std::mem::take(users).into_iter().map(address).collect();
    }
    let next_trade = w.next();
    let mode = w.next();
    let candidates = w.list(Words::user).into_iter().map(address).collect();
    assert!(w.0.next().is_none(), "words left over");

    let mut diags = Vec::new();
    let mut words = BackstopWords {
        next_trade,
        next_id: case.next_id,
        adl_shortfall_remaining: case.adl_shortfall_remaining,
    };
    let result = named_dex_backstop(&mut case.ch, mode, &candidates, &mut words, &mut diags, |_, _, _| Ok(()));
    (case.next_id, case.adl_shortfall_remaining) = (words.next_id, words.adl_shortfall_remaining);
    let next_trade = words.next_trade;
    let attempts = match result {
        Ok(attempts) => attempts,
        Err(TakeoverStop::Notional) => return "panic l1/src/exchange/impl_trading.rs:903:14".into(),
        Err(TakeoverStop::Refused(error)) => return refusal(&error),
    };
    let mut out = String::new();
    push(&mut out, match (&attempts, mode) {
        (Some(_), _) => "backstop",
        (None, 1) if !case.ch.is_main_dex => "sells-only",
        (None, _) => "none",
    });
    let attempts = attempts.unwrap_or_default();
    push(&mut out, attempts.len());
    for attempt in &attempts {
        push(&mut out, format_args!("takeover {} {}", attempt.user[0], asset_or_none(attempt.isolated)));
        let step = match &attempt.result {
            Ok(step) => step,
            Err(error) => {
                push(&mut out, format_args!("status {}", status(error)));
                continue;
            }
        };
        for record in &step.records {
            let update = liquidation_update(record, |_| 0);
            push(&mut out, format_args!("ledger {} {}", record.user[0], update.leverage_type));
            push(&mut out, format_args!("{} {}", update.liquidated_ntl.to_bits(), update.account_value.to_bits()));
        }
        step.cancelled.iter().for_each(|asset| push(&mut out, format_args!("cancel {asset} {}", attempt.user[0])));
        for f in &step.fills {
            push(&mut out, format_args!("fill {} {} {}", f.number, f.buyer[0], f.buyer_szi));
            push(&mut out, format_args!("{} {} {} {}", f.seller[0], f.seller_szi, f.px, f.asset));
            push(&mut out, format_args!("{} {} {}", f.size, f.ntl, u8::from(f.short)));
        }
        push(&mut out, "status 418");
    }
    push(&mut out, format_args!("next-trade {next_trade} ok 0"));
    push_state(&mut out, &case, !diags.is_empty());
    out
}

#[test]
fn every_interpreted_backstop_is_reproduced() {
    let mut differing = Vec::new();
    for line in VECTORS.lines() {
        let [name, input, expected] = line.split('|').collect::<Vec<_>>()[..] else { panic!("three parts: {line}") };
        let got = outcome(input);
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    let count = VECTORS.lines().count();
    assert!(count > 200, "{count}");
    assert!(differing.is_empty(), "{} of {count} differ:\n{}", differing.len(), differing.join("\n"));
}
