//! `0x2bf2ed0` up to `0x2bf3fac` interpreted from node #115's bytes, against
//! `exchange::risk_step`. The lines come from
//! `research/work-items/RE-007-node115-i3916-risk-step`: name | inputs | what the target did.

#[path = "../../clearinghouse/tests/risk_case_115/mod.rs"]
mod risk_case_115;

use clearinghouse::auto_deleverage::AdlFault;
use clearinghouse::oracle_close::{ClearinghouseFault, OraclePriceRow};
use exchange::action_dispatch::vault::FeeRoutes;
use exchange::perp_distribution::PerpFeeRecipients;
use exchange::risk_step::{deleverage_step, sides, updated_too_recently, RiskCounters, RiskInput, RiskStop};
use risk_case_115::{location, push, push_state, read_case, Words};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-risk-step/vectors.txt"
);

fn outcome(line: &str) -> String {
    let mut w = Words(line.split_whitespace());
    let mut case = read_case(&mut w);
    let adl_enabled = w.next::<u8>() != 0;
    let before = w.list(|w| OraclePriceRow::with_mark(w.next()));
    let allowed_liquidators = w.list(Words::user).into_iter().collect();
    // The earlier packets were told whom to check. The step finds out.
    w.list(Words::user);
    let routes = FeeRoutes { rates: w.list(|w| (w.user(), f64::from_bits(w.next()))), remainder: w.user() };
    let (fee_price, mut fee_value) = (f64::from_bits(w.next()), w.next::<i64>());
    let deployer = w.user();
    let recipient = u8::try_from(w.next::<i128>()).map_or(deployer, |byte| [byte; 20]);
    let (mut next_trade, mut deleveraged) = (w.next::<u64>(), w.next::<u64>());
    let scan_all = w.next::<u8>() != 0;
    let since_last = w.next();
    assert!(w.0.next().is_none(), "words left over");

    let main = case.ch.is_main_dex;
    if updated_too_recently(main, since_last) {
        return "early".into();
    }
    let fresh = std::mem::replace(&mut case.ch.oracle_rows, before);
    let mut diags = Vec::new();
    let result = deleverage_step(
        &mut case.ch,
        RiskInput {
            allowed_liquidators: &allowed_liquidators,
            scan_all,
            adl_enabled,
            adl_shortfall_remaining: case.adl_shortfall_remaining,
            recipients: if main { PerpFeeRecipients::Main(&routes) } else { PerpFeeRecipients::Named(recipient) },
            fee_price,
        },
        RiskCounters { next_trade: &mut next_trade, fee_value: &mut fee_value, deleveraged: &mut deleveraged },
        |ch| ch.oracle_rows = fresh,
        &mut diags,
    );
    let step = match result {
        Ok(step) => step,
        Err(RiskStop::FeeValue) => return "panic library/core/src/num/mod.rs:418:5".into(),
        Err(RiskStop::Adl(AdlFault::NoCounterparty)) => return "panic l1/src/clearinghouse/clearinghouse.rs:1832:56".into(),
        Err(RiskStop::Adl(AdlFault::Notional)) => return "panic l1/src/clearinghouse/clearinghouse.rs:1903:96".into(),
        Err(RiskStop::Adl(AdlFault::State(ClearinghouseFault::PositionApplyRejected))) => {
            return "panic l1/src/clearinghouse/clearinghouse.rs:1537:109".into()
        }
        Err(RiskStop::Adl(AdlFault::State(fault))) => return format!("panic {}", location(&fault)),
    };

    let mut out = String::new();
    push(&mut out, format_args!("scanned {}", step.scanned.len()));
    step.scanned.iter().for_each(|user| push(&mut out, user[0]));
    push(&mut out, format_args!("fills {}", step.outcome.trades.values().map(Vec::len).sum::<usize>()));
    for (&(asset, short), trades) in &step.outcome.trades {
        for trade in trades {
            push(&mut out, format_args!("{} {asset} {}", trade.id, u8::from(short)));
            // r9 of `0x276d4d0`: the buyer's side and the seller's, each with the direction closed.
            let [buyer, seller] = sides(trade, short).map(|side| side as u32);
            push(&mut out, buyer | seller << 16 | u32::from(short) * 0x100_0100);
        }
    }
    push(&mut out, format_args!("cancelled {}", step.cancelled().count()));
    step.cancelled().for_each(|(asset, user)| push(&mut out, format_args!("{asset} {}", user[0])));
    push(&mut out, format_args!("collected {}", step.collected.len()));
    step.collected.iter().for_each(|left| push(&mut out, left));
    push(&mut out, format_args!("payments {}", step.payments.len()));
    step.payments.iter().for_each(|(user, amount)| push(&mut out, format_args!("{} {amount}", user[0])));
    push(&mut out, format_args!("fee-value {fee_value} liquidations {deleveraged} next-trade {next_trade} ok 0"));
    push_state(&mut out, &case, !diags.is_empty());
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
    assert!(count > 300, "{count}");
    assert!(differing.is_empty(), "{} of {count} differ:\n{}", differing.len(), differing.join("\n"));
}
