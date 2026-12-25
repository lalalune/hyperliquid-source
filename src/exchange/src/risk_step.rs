//! The start of node #115's periodic risk step for one DEX: `0x2bf2ed0..0x2bf3fac`, with its copies
//! in `0x54cfa90` and `0x54d57b0`. New prices, the accounts below maintenance margin,
//! auto-deleveraging with its distributor, and what the exchange does with the trades.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-risk-step`, which interprets the target's bytes
//! for this part and compares every field below. Names are inferred.

use std::collections::BTreeSet;

use clearinghouse::auto_deleverage::{
    accounts_below_maintenance, auto_deleverage, credit_cross, AdlFault, AdlInput, AdlOutcome, AdlTrade,
};
use clearinghouse::oracle_close::{OraclePriceRow, PerpClearinghouseState};

use crate::perp_distribution::{distribute_perp_fee, PerpFeeRecipients};
use crate::Address;

/// The least time between two updates of a named DEX, in nanoseconds (`0x2bf2f95`).
pub const LEAST_BETWEEN_UPDATES: i128 = 2_500_000_000;

/// `0x2bf2f4b..0x2bf30b2`: a named DEX that was updated less than [`LEAST_BETWEEN_UPDATES`] ago is
/// refused with error `0x7c`. The main DEX has no such limit.
pub fn updated_too_recently(main: bool, since_last: i128) -> bool {
    !main && since_last < LEAST_BETWEEN_UPDATES
}

/// Exchange words that the step reads and writes.
pub struct RiskCounters<'a> {
    /// `+0x38`
    pub next_trade: &'a mut u64,
    /// `+0x950`, the fee tracker's word `+0x178`.
    pub fee_value: &'a mut i64,
    /// `+0xb70`: steps in which something was deleveraged.
    pub deleveraged: &'a mut u64,
}

pub struct RiskInput<'a> {
    /// `+0x41e8`: the checkpoint's `allowed_liquidators`. Their shortfalls are closed at once.
    pub allowed_liquidators: &'a BTreeSet<Address>,
    /// Clearinghouse byte `+0x140`: look at every account and not only at the active ones.
    pub scan_all: bool,
    /// Clearinghouse byte `+0x508`.
    pub adl_enabled: bool,
    /// Clearinghouse word `+0x4b8`.
    pub adl_shortfall_remaining: u64,
    pub recipients: PerpFeeRecipients<'a>,
    /// Clearinghouse `+0x4e0`.
    pub fee_price: f64,
}

/// How a side of a finished trade is shown to `0x276d4d0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DeleveragedSide {
    ClosedCross = 1,
    ClosedIsolated = 2,
    Counterparty = 4,
}

/// The buyer's and the seller's side.
pub fn sides(trade: &AdlTrade, short: bool) -> [DeleveragedSide; 2] {
    let closed = match trade.isolated {
        Some(_) => DeleveragedSide::ClosedIsolated,
        None => DeleveragedSide::ClosedCross,
    };
    if short { [closed, DeleveragedSide::Counterparty] } else { [DeleveragedSide::Counterparty, closed] }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DeleverageStep {
    /// The accounts below maintenance margin at the new marks.
    pub scanned: BTreeSet<Address>,
    /// The set that `0x446c200` leaves behind its pointer in `r9`. The market liquidations look at these.
    pub left: BTreeSet<Address>,
    /// The trades become fills in this order, all of them before the first cancellation.
    pub outcome: AdlOutcome,
    /// What each settled account had left, and the payments made from it.
    pub collected: Vec<i64>,
    pub payments: Vec<(Address, i64)>,
}

impl DeleverageStep {
    /// `0x2bf3b68..0x2bf3f3c`: whose orders in which asset are cancelled, with reason 13.
    pub fn cancelled(&self) -> impl Iterator<Item = (u64, Address)> + '_ {
        self.outcome.closed.iter().flat_map(|(&asset, users)| users.iter().map(move |&user| (asset, user)))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RiskStop {
    Adl(AdlFault),
    /// `library/core/src/num/mod.rs:418:5` in the distributor.
    FeeValue,
}

/// `0x2bf33a5..0x2bf3f3c`.
///
/// `refresh` stands for `0x274f9d0` and brings the new marks. The prices are copied before it, so
/// shortfalls are found at the new marks and closed at the ones before.
pub fn deleverage_step(
    ch: &mut PerpClearinghouseState,
    input: RiskInput<'_>,
    counters: RiskCounters<'_>,
    refresh: impl FnOnce(&mut PerpClearinghouseState),
    diags: &mut Vec<&'static str>,
) -> Result<DeleverageStep, RiskStop> {
    let prices: Vec<OraclePriceRow> = ch.oracle_rows.clone();
    refresh(ch);
    let scanned = accounts_below_maintenance(ch, input.scan_all, diags)
        .map_err(|fault| RiskStop::Adl(fault.into()))?;

    let mut step = DeleverageStep::default();
    let mut accounts = scanned.clone();
    let mut stopped = false;
    let mut credit_diags = Vec::new();
    let result = auto_deleverage(
        ch,
        AdlInput {
            prices,
            immediate: input.allowed_liquidators,
            enabled: input.adl_enabled,
            adl_shortfall_remaining: input.adl_shortfall_remaining,
        },
        &mut accounts,
        counters.next_trade,
        |ch, left| {
            // After a stop the target is gone. What the rest does here is never returned.
            if stopped {
                return;
            }
            let Ok(paid) = distribute_perp_fee(input.recipients, [0, left], input.fee_price, *counters.fee_value) else {
                stopped = true;
                return;
            };
            // Paid at once: a recipient that is settled later loses it again.
            for &(user, amount) in &paid.payments {
                credit_cross(ch, &user, amount, &mut credit_diags);
            }
            step.collected.push(left);
            step.payments.extend(paid.payments);
            *counters.fee_value = paid.fee_value;
        },
        diags,
    );
    if stopped {
        return Err(RiskStop::FeeValue);
    }
    diags.append(&mut credit_diags);
    step.outcome = result.map_err(RiskStop::Adl)?;
    step.scanned = scanned;
    step.left = accounts;
    if !step.outcome.trades.is_empty() {
        *counters.deleveraged = counters.deleveraged.saturating_add(1);
    }
    Ok(step)
}
