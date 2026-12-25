//! Every whole call of `0x2c300a0` interpreted from node #115's bytes, against
//! `exchange::takeover_step`. The lines come from
//! `research/work-items/RE-007-node115-i3916-takeover-step`: name | inputs | what the target did.

#[path = "../../clearinghouse/tests/risk_case_115/mod.rs"]
mod risk_case_115;

use clearinghouse::backstop_takeover::TakeoverError;
use exchange::takeover_step::{liquidation_update, takeover_step, TakeoverStop};
use risk_case_115::{push, push_state, read_case, refusal, Case, Words};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-takeover-step/vectors.txt"
);

fn outcome(line: &str) -> String {
    let mut w = Words(line.split_whitespace());
    let Case { mut ch, mut adl_shortfall_remaining, mut next_id, plan, user, isolated } = read_case(&mut w);
    let mut next_trade = w.next();
    let decimals: Vec<u8> = w.list(Words::next);
    assert!(w.0.next().is_none(), "words left over");
    let mut diags = Vec::new();
    let result = takeover_step(
        &mut ch, &mut next_trade, &mut next_id, &mut adl_shortfall_remaining, &user, isolated, &plan, &mut diags,
    );
    let mut out = String::new();
    let head = match result {
        Err(TakeoverStop::Notional) => return "panic l1/src/exchange/impl_trading.rs:903:14".into(),
        Err(TakeoverStop::Refused(error @ TakeoverError::Fault(_))) => return refusal(&error),
        Err(TakeoverStop::Refused(error)) => refusal(&error),
        Ok(step) => {
            push(&mut out, format_args!("numbers {}", step.records.len()));
            step.records.iter().for_each(|r| push(&mut out, r.id));
            push(&mut out, format_args!("ledger {}", step.records.len()));
            for record in &step.records {
                let update = liquidation_update(record, |asset| decimals[(asset % 10_000) as usize]);
                push(&mut out, format_args!("{} {}", record.user[0], update.leverage_type));
                push(&mut out, format_args!("{} {}", update.liquidated_ntl.to_bits(), update.account_value.to_bits()));
                push(&mut out, update.positions.len());
                for (asset, size) in update.positions {
                    push(&mut out, format_args!("A{} {}", asset % 10_000, size.to_bits()));
                }
            }
            push(&mut out, format_args!("cancelled {}", step.cancelled.len()));
            step.cancelled.iter().for_each(|asset| push(&mut out, asset));
            push(&mut out, format_args!("fills {}", step.fills.len()));
            for f in &step.fills {
                push(&mut out, format_args!("{} {} {}", f.number, f.buyer[0], f.buyer_szi));
                push(&mut out, format_args!("{} {} {} {}", f.seller[0], f.seller_szi, f.px, f.asset));
                push(&mut out, format_args!("{} {} {}", f.size, f.ntl, u8::from(f.short)));
                // What `0x276d4d0` gets in r9: for each side a kind and whether the position was short.
                let kind = 1 + u32::from(f.isolated);
                push(&mut out, kind * 0x1_0001 + u32::from(f.short) * 0x100_0100);
            }
            "ok 0".into()
        }
    };
    push(&mut out, format_args!("next-trade {next_trade} {head}"));
    push_state(&mut out, &Case { ch, adl_shortfall_remaining, next_id, plan, user, isolated }, !diags.is_empty());
    out
}

#[test]
fn every_interpreted_step_is_reproduced() {
    let mut differing = Vec::new();
    for line in VECTORS.lines() {
        let [name, input, expected] = line.split('|').collect::<Vec<_>>()[..] else { panic!("three parts: {line}") };
        let got = outcome(input);
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    let count = VECTORS.lines().count();
    assert!(count > 390, "{count}");
    assert!(differing.is_empty(), "{} of {count} differ:\n{}", differing.len(), differing.join("\n"));
}
