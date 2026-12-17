//! How node #115 finds the borrow-lend accounts to liquidate: `0x3698ee0` with its test of one
//! account `0x3876b80`, and the mark for a short backstop liquidator at `0x2be7db7`.

use std::collections::BTreeMap;

use node115_element_builder::Reserve;

use crate::backstop_withdrawal::{account_value, AccountValue, WithdrawStop};
use crate::bole_position::{LegFault, UserPositions};
use crate::set_bole::SYSTEM_USER;
use crate::token_scaling::TokenDecimals;

/// The least debt, in wei of token 0, for which amounts are worked out (`0x3876cec`).
pub const LEAST_PLANNED_DEBT: u64 = 1_000_000;

/// `0x3876bd3`: whether an account is to be liquidated, and if so, whether `0x36961e0` works
/// out amounts for it. It does not for a small debt, or for one beyond the last weighted sum.
pub(crate) fn outcome(value: &AccountValue) -> Option<bool> {
    let [_, start, full] = value.weighted;
    if value.borrowed > full {
        Some(false)
    } else {
        (value.borrowed > start).then_some(value.borrowed >= LEAST_PLANNED_DEBT)
    }
}

/// `0x3698ee0`. The accounts to liquidate with the flag for `0x36961e0`, by address. Every
/// account is valued, so a panic in any of them comes before a status. The first status by
/// address ends the scan, even if it is that of the liquidator, which is never in the result.
pub fn liquidation_scan(
    users: &BTreeMap<[u8; 20], UserPositions>,
    reserves: &BTreeMap<u64, Reserve>,
    tokens: &[TokenDecimals],
) -> Result<BTreeMap<[u8; 20], bool>, WithdrawStop> {
    let mut found = BTreeMap::new();
    let mut failed = None;
    for (&user, positions) in users {
        match account_value(positions, reserves, tokens, None) {
            Ok(value) => {
                if let Some(planned) = outcome(&value).filter(|_| user != SYSTEM_USER) {
                    found.insert(user, planned);
                }
            }
            Err(stop @ WithdrawStop::Fault(_)) => return Err(stop),
            Err(stop) => failed = failed.or(Some(stop)),
        }
    }
    failed.map_or(Ok(found), Err)
}

/// Where the target panics in [`mark_liquidator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkFault {
    Value(LegFault),
    /// A word that does not fit a signed one (`0x4215919`, `0x2bea3f1`).
    Signed,
}

fn signed(word: u64) -> Result<i64, MarkFault> {
    i64::try_from(word).map_err(|_| MarkFault::Signed)
}

/// `0x4215880` for the liquidator: supplies without an LTV count too.
pub(crate) fn liquidator_margin(value: &AccountValue) -> Result<i64, MarkFault> {
    let margin = signed(value.collateral)? - signed(value.borrowed)?;
    Ok(margin.saturating_add(signed(value.other)?))
}

/// The two bytes of the exchange state that [`mark_liquidator`] writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switches {
    /// `+0x7bc`.
    pub enabled: bool,
    /// `+0x7bd`, which blocks borrowing and withdrawing.
    pub short: bool,
}

/// `0x2be7db7..0x2be7fc5`, the end of the periodic step. `positions` are the liquidator's and
/// `limit` is the amount at `+0x7b0`. The mark is set when debts exceed supplies by more than the
/// limit, and cleared when they exceed them by at most 0.8 of it. In between it stays. If the
/// account has no value, borrow-lend is switched off and the mark stays.
pub fn mark_liquidator(
    switches: &mut Switches,
    limit: u64,
    positions: &UserPositions,
    reserves: &BTreeMap<u64, Reserve>,
    tokens: &[TokenDecimals],
) -> Result<(), MarkFault> {
    let value = match account_value(positions, reserves, tokens, None) {
        Ok(value) => value,
        Err(WithdrawStop::Status(_)) => {
            switches.enabled = false;
            return Ok(());
        }
        Err(WithdrawStop::Fault(fault)) => return Err(MarkFault::Value(fault)),
    };
    let margin = liquidator_margin(&value)?;
    let limit = signed(limit)?;
    let missing = -margin; // both sums are below 2^63
    if missing > limit {
        switches.short = true;
    } else if missing <= (limit as f64 * 0.8) as i64 {
        switches.short = false;
    }
    Ok(())
}
