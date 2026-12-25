//! `0x446c200` with its distributor `0x4479590` interpreted from node #115's bytes, against
//! `clearinghouse::auto_deleverage` joined to `exchange::perp_distribution`. The lines come from
//! `research/work-items/RE-007-node115-i3916-adl-distribution`: name | inputs | what the target left.

#[path = "../../clearinghouse/tests/risk_case_115/mod.rs"]
mod risk_case_115;

use std::collections::BTreeSet;

use clearinghouse::auto_deleverage::{auto_deleverage, credit_cross, AdlFault, AdlInput};
use clearinghouse::oracle_close::{ClearinghouseFault, OraclePriceRow};
use clearinghouse::Address;
use exchange::action_dispatch::vault::FeeRoutes;
use exchange::perp_distribution::{distribute_perp_fee, PerpFeeRecipients};
use risk_case_115::{push, push_deleveraging, push_state, read_case, Case, Words};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-007-node115-i3916-adl-distribution/vectors.txt"
);

fn outcome(line: &str) -> String {
    let mut w = Words(line.split_whitespace());
    let mut case = read_case(&mut w);
    let takeover_id = case.next_id;
    let enabled = w.next::<u8>() != 0;
    let prices = w.list(|w| OraclePriceRow::with_mark(w.next()));
    let immediate = w.list(Words::user).into_iter().collect();
    let mut checked: BTreeSet<Address> = w.list(Words::user).into_iter().collect();
    let routes = FeeRoutes {
        rates: w.list(|w| (w.user(), f64::from_bits(w.next()))),
        remainder: w.user(),
    };
    let (price, mut fee_value) = (f64::from_bits(w.next()), w.next::<i64>());
    let deployer = w.user();
    let recipient = u8::try_from(w.next::<i128>()).map_or(deployer, |byte| [byte; 20]);
    assert!(w.0.next().is_none(), "words left over");

    let input = AdlInput {
        prices,
        immediate: &immediate,
        enabled,
        adl_shortfall_remaining: case.adl_shortfall_remaining,
    };
    let main = case.ch.is_main_dex;
    let (mut collected, mut payments) = (Vec::new(), Vec::new());
    let (mut diags, mut credit_diags) = (Vec::new(), Vec::new());
    let mut stopped = false;
    let result = auto_deleverage(
        &mut case.ch,
        input,
        &mut checked,
        &mut case.next_id,
        |ch, left| {
            collected.push(left);
            let recipients = if main { PerpFeeRecipients::Main(&routes) } else { PerpFeeRecipients::Named(recipient) };
            let Ok(paid) = distribute_perp_fee(recipients, [0, left], price, fee_value) else {
                stopped = true;
                return;
            };
            for &(user, amount) in &paid.payments {
                credit_cross(ch, &user, amount, &mut credit_diags);
            }
            payments.extend(paid.payments);
            fee_value = paid.fee_value;
        },
        &mut diags,
    );
    if stopped {
        return "panic library/core/src/num/mod.rs:418:5".into();
    }
    let done = match result {
        Ok(done) => done,
        Err(AdlFault::NoCounterparty) => return "panic l1/src/clearinghouse/clearinghouse.rs:1832:56".into(),
        Err(AdlFault::State(ClearinghouseFault::PositionApplyRejected)) => {
            return "panic l1/src/clearinghouse/clearinghouse.rs:1537:109".into()
        }
        Err(other) => panic!("no target counterpart in the vectors: {other:?}"),
    };
    // The counter's own saturation has no diagnostic in the Rust distributor.
    let saturated = !diags.is_empty() || !credit_diags.is_empty();
    let mut out = String::new();
    push_deleveraging(&mut out, &done, &collected, &case, &checked);
    push_state(&mut out, &Case { next_id: takeover_id, ..case }, saturated);
    push(&mut out, format_args!("payments {}", payments.len()));
    payments.iter().for_each(|(user, amount)| push(&mut out, format_args!("{} {amount}", user[0])));
    push(&mut out, format_args!("fee-value {fee_value}"));
    out
}

#[test]
fn deleveraging_with_its_distributor_is_reproduced() {
    let mut differing = Vec::new();
    for line in VECTORS.lines() {
        let [name, input, expected] = line.split('|').collect::<Vec<_>>()[..] else { panic!("three parts: {line}") };
        let got = outcome(input);
        if got != expected {
            differing.push(format!("{name}\n  target {expected}\n  model  {got}"));
        }
    }
    let count = VECTORS.lines().count();
    assert!(count > 100, "{count}");
    assert!(differing.is_empty(), "{} of {count} differ:\n{}", differing.len(), differing.join("\n"));
}
