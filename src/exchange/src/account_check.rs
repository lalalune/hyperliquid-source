//! Node #115's check of one account before it is liquidated, `0x2c38bc0`.
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Evidence: `research/work-items/RE-007-node115-i3916-account-check`, which interprets the target's bytes.
//! The market liquidations of the risk step call it for accounts of class 3 and 4
//! (`0x2bf2ed0`), and `crate::liquidation_step` contains the same check for borrow-lend accounts. Names are inferred.

use crate::backstop_withdrawal::AccountValue;
use crate::dex_risk::Site;
use crate::liquidation_scan::outcome;
use crate::liquidation_step::LiquidationCounts;
use crate::market_liquidation::AccountCheck;
use crate::set_bole::SYSTEM_USER;
use crate::Address;

/// The three callees.
pub trait CheckHost {
    /// `0x2a84e60`: the tokens whose perps are at risk, or `None` if the account is well.
    fn perps_at_risk(
        &mut self,
        at: &mut Site<'_>,
        user: &Address,
        with_borrow_lend: bool,
    ) -> Option<Vec<u64>>;
    /// `0x2bf9910` with reason 13.
    fn cancel_orders(&mut self, at: &mut Site<'_>, user: &Address);
    /// `0x369d2c0` for the user's row at exchange `+0x670`, or its status.
    fn borrow_lend_value(&mut self, at: &mut Site<'_>, user: &Address) -> Result<AccountValue, u8>;
}

/// An account that is at risk gets its orders cancelled and is looked at again. A status of the
/// first look at its debt is not looked at again, and it leaves the account at risk.
pub fn account_check(
    at: &mut Site<'_>,
    host: &mut impl CheckHost,
    user: &Address,
    with_borrow_lend: bool,
) -> AccountCheck {
    count(at, user, |counts| &mut counts.checks);
    let tokens = host.perps_at_risk(at, user, with_borrow_lend);
    let debt = debt_at_risk(at, host, user, with_borrow_lend);
    if tokens.is_none() && debt == Ok(false) {
        return AccountCheck::Healthy;
    }
    count(at, user, |counts| &mut counts.cancellations);
    host.cancel_orders(at, user);
    let tokens = host.perps_at_risk(at, user, with_borrow_lend);
    let debt = debt.and_then(|_| debt_at_risk(at, host, user, with_borrow_lend));
    if tokens.is_none() && debt == Ok(false) {
        return AccountCheck::Recovered;
    }
    AccountCheck::AtRisk {
        tokens,
        refused: debt.is_err(),
    }
}

fn debt_at_risk(
    at: &mut Site<'_>,
    host: &mut impl CheckHost,
    user: &Address,
    looked_at: bool,
) -> Result<bool, u8> {
    if !looked_at {
        return Ok(false);
    }
    let value = host.borrow_lend_value(at, user)?;
    Ok(*user != SYSTEM_USER && outcome(&value).is_some())
}

/// The counter of the exchange at `+0xa78` and the account's own one at `+0x9b0`. Both saturate.
fn count(at: &mut Site<'_>, user: &Address, counter: impl Fn(&mut LiquidationCounts) -> &mut u64) {
    let risk = &mut at.exchange.risk;
    let own = risk.liquidations_by_account.entry(*user).or_default();
    for counts in [&mut risk.liquidations, own] {
        let count = counter(counts);
        *count = count.saturating_add(1);
    }
}
