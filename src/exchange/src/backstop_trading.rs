//! What the backstop liquidator of borrow-lend trades in node #115: `0x2a8be00`, which
//! decides the withdrawals and orders, and `0x3699410`, which values its positions.

use std::collections::BTreeMap;

use node115_element_builder::Reserve;

use crate::bole_position::UserPositions;
use crate::bole_reserve::{shares_to_wei_ceil, shares_to_wei_floor};
use crate::token_scaling::{scaled_percent_div, ScalingError, TokenDecimals};

/// A value in token 0 that does not fit (`0x2a8c391`).
pub const VALUE_OUT_OF_RANGE: u8 = 7;

/// A position in a token without a reserve (`0x3693967`).
pub const NO_RESERVE: u8 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackstopStop {
    /// The status byte returned instead of `0x11`. The caller then switches borrow-lend off.
    Status(u8),
    /// Where the target panics on inconsistent metadata.
    Metadata(ScalingError),
}

/// The liquidator's account, as used by `0x2a8be00`.
pub trait BackstopAccount {
    /// The spot balance in wei, including any part on hold.
    fn balance(&self, token: u64) -> u64;
    /// [`crate::backstop_withdrawal::withdraw`] without an amount, then the credit to the spot balance.
    fn withdraw(&mut self, token: u64) -> Result<(), u8>;
    /// `0x2c75420`, which is [`crate::backstop_order::backstop_order`].
    fn trade(&mut self, token: u64, sell: bool, amount: u64);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holding {
    pub token: u64,
    /// In wei, rounded up.
    pub borrowed: u64,
    /// In wei, rounded down.
    pub supplied: u64,
}

/// `0x3693570`: positions in wei, by token.
pub fn holdings(
    positions: &UserPositions,
    reserves: &BTreeMap<u64, Reserve>,
) -> Result<Vec<Holding>, u8> {
    let row = |(&token, position): (&u64, &crate::bole_position::Position)| {
        let reserve = reserves.get(&token).ok_or(NO_RESERVE)?;
        let borrowed = shares_to_wei_ceil(position.borrow.shares, reserve.borrow_state.index);
        let supplied = shares_to_wei_floor(position.supply.shares, reserve.supply_state.index);
        Ok(Holding {
            token,
            borrowed: borrowed.map_err(|error| error as u8)?,
            supplied: supplied.map_err(|error| error as u8)?,
        })
    };
    positions.iter().map(row).collect()
}

/// `0x2a8be00`. The needed value is the debt in token 0 plus the value of what is missing of each
/// other borrowed token. When the token 0 at hand does not cover it, every token that is not
/// borrowed is sold. Then, if anything is needed, the missing amounts are bought.
///
/// `enabled` is the switch at `+0x7bc`. The stop leaves earlier withdrawals and orders in place.
pub fn trade_backstop(
    enabled: bool,
    positions: &UserPositions,
    reserves: &BTreeMap<u64, Reserve>,
    tokens: &[TokenDecimals],
    account: &mut impl BackstopAccount,
) -> Result<(), BackstopStop> {
    if !enabled {
        return Ok(());
    }
    let holdings = holdings(positions, reserves).map_err(BackstopStop::Status)?;
    let value = |amount, token, px, round_up| {
        scaled_percent_div(amount, token as usize, px, round_up, tokens)
            .map_err(BackstopStop::Metadata)?
            .ok_or(BackstopStop::Status(VALUE_OUT_OF_RANGE))
    };

    let (mut cash, mut needed) = (0_u64, 0_u64);
    let mut missing = BTreeMap::new();
    for &Holding {
        token,
        borrowed,
        supplied,
    } in &holdings
    {
        let reserve = &reserves[&token];
        // Only what the pool holds can be withdrawn.
        let at_hand = supplied
            .min(reserve.balances[0])
            .saturating_add(account.balance(token));
        let owed = if token == 0 {
            cash = value(at_hand, token, reserve.oracle_px, false)?;
            borrowed
        } else if borrowed != 0 {
            let amount = borrowed.saturating_sub(at_hand);
            missing.insert(token, amount);
            amount
        } else {
            continue;
        };
        needed = needed.saturating_add(value(owed, token, reserve.oracle_px, true)?);
    }

    if needed > cash {
        for &Holding { token, .. } in &holdings {
            if token != 0 && !missing.contains_key(&token) {
                account.withdraw(token).map_err(BackstopStop::Status)?;
                account.trade(token, true, account.balance(token));
            }
        }
    }
    if needed != 0 {
        account.withdraw(0).map_err(BackstopStop::Status)?;
        // A borrowed token is withdrawn even when nothing of it is missing.
        for (token, amount) in missing {
            account.withdraw(token).map_err(BackstopStop::Status)?;
            account.trade(token, false, amount);
        }
    }
    Ok(())
}
