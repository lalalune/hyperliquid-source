//! The setting variants of the `SetBole` vote in node #115, in the three
//! `vote_global.rs` handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50`.
//! [`crate::reserve_vote`] has the `Reserve` variant.
//!
//! Offsets are within the exchange state. Settings whose meaning is not established are
//! named by their offset.

use std::collections::BTreeMap;

use action_dispatch::{
    account_preparation::borrow_lend::Settings as BorrowLendSettings, account_windows::Limits,
};
use node115_element_builder::{Change, Reserve, CAP_LIMIT};

use crate::bole_position::UserPositions;
use crate::bole_reserve::{shares_to_wei_ceil, shares_to_wei_floor, BoleMathError, BOLE_SCALE};
use crate::reserve_vote::{fraction_text, ReserveVoteError, SpotView};

/// Limits for one token, in the map at `+0x680`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiquidatorToken {
    /// `+0x00`, value at `+0x08`.
    pub cap: Option<u64>,
    /// `+0x10`; zero means no bound.
    pub min_px: u64,
    /// `+0x18`; zero means no bound.
    pub max_px: u64,
}

#[derive(Clone, Debug)]
pub struct BoleSettings {
    /// `+0x748..+0x768` and `+0x7ba..=+0x7bd`. No variant sets the byte at `+0x7bd`.
    pub borrow_lend: BorrowLendSettings,
    /// `+0x728..+0x748`. No variant sets the first period.
    pub account_limits: Limits,
    /// A fraction of at most 1, scaled by `10^14`.
    pub fraction_6e8: u64,
    pub flag_6f0: bool,
    pub amount_788: u64,
    pub amount_790: u64,
    pub amount_798: u64,
    pub amount_7b0: u64,
    /// Lets accounts of class 4 act.
    pub flag_7b8: bool,
    /// The same for classes 3 and above 4.
    pub flag_7b9: bool,
    pub liquidator_tokens: BTreeMap<u64, LiquidatorToken>,
}

/// The seven optional fields of `RateLimit`. A period cannot be zero: that is its absent
/// form.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateLimit {
    /// `+0x730` and `+0x740`.
    pub account_maxima: [Option<u64>; 2],
    /// `+0x738`.
    pub account_second_period_ms: Option<std::num::NonZeroU64>,
    /// `+0x750` and `+0x748`.
    pub global_maximum: Option<u64>,
    pub global_period_ms: Option<std::num::NonZeroU64>,
    /// `+0x760` and `+0x758`.
    pub user_maximum: Option<u64>,
    pub user_period_ms: Option<std::num::NonZeroU64>,
}

/// The comment on each variant is the first word of the vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetBole<'a> {
    /// 2
    Enabled(bool),
    /// 5
    BackstopLiquidatorTokenParams {
        token: u64,
        min_px: Option<&'a str>,
        max_px: Option<&'a str>,
        /// Zero removes the cap.
        cap: Option<u64>,
    },
    /// 6
    BlockBorrow(bool),
    /// 7
    RequireSupplyLiquidity(bool),
    /// 8
    Flag6f0(bool),
    /// 9
    Fraction6e8(&'a str),
    /// 11
    Flag7b8(bool),
    /// 12
    Flag7b9(bool),
    /// 13
    Amount790(u64),
    /// 14
    Amount798(u64),
    /// 15
    Amount788(u64),
    /// 16
    RateLimit(RateLimit),
    /// 17
    Amount7b0(u64),
    /// 19. The name is matched by effect.
    ResetIndex { token: u64, side: Side },
}

/// The side of a reserve, with its value in the vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// 0
    Borrow,
    /// 1
    Supply,
}

/// Failures of [`reset_index`], by the target's result byte. The vote reports all but the
/// first as [`ReserveVoteError::Rejected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetIndexError {
    /// 9
    NoReserve,
    /// 3 for a balance that does not fit.
    Balance(BoleMathError),
    /// 7: the sum of the balances does not fit.
    Total,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SetBoleError {
    /// `0x154` with the value: it is not below [`CAP_LIMIT`].
    AmountOutOfRange(u64),
    /// `0xf1` with subtype 0: the token has no reserve.
    NoReserve,
    /// Failures shared with the `Reserve` variant.
    Vote(ReserveVoteError),
}

impl From<ReserveVoteError> for SetBoleError {
    fn from(error: ReserveVoteError) -> Self {
        Self::Vote(error)
    }
}

fn amount(value: u64) -> Result<u64, SetBoleError> {
    if value < CAP_LIMIT {
        Ok(value)
    } else {
        Err(SetBoleError::AmountOutOfRange(value))
    }
}

/// `0x3694bb0`. The bounds are checked before anything is stored, but a token seen for
/// the first time gets an empty row even when they are refused.
pub fn set_liquidator_token(
    tokens: &mut BTreeMap<u64, LiquidatorToken>,
    token: u64,
    min_px: Change,
    max_px: Change,
    cap: Change,
) -> Result<(), ReserveVoteError> {
    let row = tokens.entry(token).or_default();
    let bound = |stored, change| match change {
        Change::Keep => stored,
        Change::Clear => 0,
        Change::Set(value) => value,
    };
    let (min_px, max_px) = (bound(row.min_px, min_px), bound(row.max_px, max_px));
    if max_px != 0 && max_px < min_px {
        return Err(ReserveVoteError::Rejected);
    }
    let cap = match cap {
        Change::Keep => row.cap,
        Change::Clear => None,
        Change::Set(value) => Some(value),
    };
    *row = LiquidatorToken {
        cap,
        min_px,
        max_px,
    };
    Ok(())
}

/// `0x2761c40` and its twins `0x5490540` and `0x54905d0`. Every holder's shares become
/// what they are worth at the current index, rounded up for borrows and down for supplies.
/// The index returns to [`BOLE_SCALE`] and the total becomes the sum of the new balances,
/// whatever it was before. A refused reset changes nothing.
pub fn reset_index(
    reserves: &mut BTreeMap<u64, Reserve>,
    users: &mut BTreeMap<[u8; 20], UserPositions>,
    token: u64,
    side: Side,
) -> Result<(), ResetIndexError> {
    let reserve = reserves.get_mut(&token).ok_or(ResetIndexError::NoReserve)?;
    let state = match side {
        Side::Borrow => &mut reserve.borrow_state,
        Side::Supply => &mut reserve.supply_state,
    };
    let mut total = 0_u64;
    let mut balances = Vec::new();
    for (user, positions) in users.iter() {
        let Some(position) = positions.get(&token) else {
            continue;
        };
        let balance = match side {
            Side::Borrow => shares_to_wei_ceil(position.borrow.shares, state.index),
            Side::Supply => shares_to_wei_floor(position.supply.shares, state.index),
        }
        .map_err(ResetIndexError::Balance)?;
        total = total.checked_add(balance).ok_or(ResetIndexError::Total)?;
        balances.push((*user, balance));
    }
    state.total_shares = total;
    state.index = BOLE_SCALE;
    for (user, balance) in balances {
        let position = users.get_mut(&user).and_then(|held| held.get_mut(&token));
        let position = position.expect("collected above");
        match side {
            Side::Borrow => position.borrow.shares = balance,
            Side::Supply => position.supply.shares = balance,
        }
    }
    Ok(())
}

impl RateLimit {
    /// `0x28d60a9`. Each field is stored before the next one is checked, so a refused
    /// vote can leave earlier fields changed.
    fn apply(self, settings: &mut BoleSettings) -> Result<(), SetBoleError> {
        let account = &mut settings.account_limits;
        let [first_maximum, second_maximum] = &mut account.maxima;
        // The shared limits hold the user window first.
        let shared = &mut settings.borrow_lend.limits;
        let [user_maximum, global_maximum] = &mut shared.maxima;
        let [user_period, global_period] = &mut shared.periods_ms;
        let period = |value: Option<std::num::NonZeroU64>| value.map(u64::from);
        for (value, field) in [
            (self.account_maxima[0], first_maximum),
            (self.account_maxima[1], second_maximum),
            (
                period(self.account_second_period_ms),
                &mut account.periods_ms[1],
            ),
            (self.global_maximum, global_maximum),
            (period(self.global_period_ms), global_period),
            (self.user_maximum, user_maximum),
            (period(self.user_period_ms), user_period),
        ] {
            if let Some(value) = value {
                *field = amount(value)?;
            }
        }
        Ok(())
    }
}

impl SetBole<'_> {
    pub fn apply(
        &self,
        settings: &mut BoleSettings,
        spot: &SpotView<'_>,
        reserves: &mut BTreeMap<u64, Reserve>,
        users: &mut BTreeMap<[u8; 20], UserPositions>,
    ) -> Result<(), SetBoleError> {
        match *self {
            Self::Enabled(value) => settings.borrow_lend.enabled = value,
            Self::BlockBorrow(value) => settings.borrow_lend.block_borrow = value,
            Self::RequireSupplyLiquidity(value) => {
                settings.borrow_lend.require_supply_liquidity = value;
            }
            Self::Flag6f0(value) => settings.flag_6f0 = value,
            Self::Flag7b8(value) => settings.flag_7b8 = value,
            Self::Flag7b9(value) => settings.flag_7b9 = value,
            Self::Amount788(value) => settings.amount_788 = amount(value)?,
            Self::Amount790(value) => settings.amount_790 = amount(value)?,
            Self::Amount798(value) => settings.amount_798 = amount(value)?,
            Self::Amount7b0(value) => settings.amount_7b0 = amount(value)?,
            Self::Fraction6e8(text) => {
                let value = fraction_text(text)?;
                if value > BOLE_SCALE {
                    return Err(ReserveVoteError::Rejected.into());
                }
                settings.fraction_6e8 = value;
            }
            Self::RateLimit(limits) => limits.apply(settings)?,
            Self::ResetIndex { token, side } => {
                if token >= spot.meta.tokens.len() as u64 {
                    return Err(ReserveVoteError::UnknownToken(token).into());
                }
                reset_index(reserves, users, token, side).map_err(|error| match error {
                    ResetIndexError::NoReserve => SetBoleError::NoReserve,
                    _ => ReserveVoteError::Rejected.into(),
                })?;
            }
            Self::BackstopLiquidatorTokenParams {
                token,
                min_px,
                max_px,
                cap,
            } => {
                if token >= spot.meta.tokens.len() as u64 {
                    return Err(ReserveVoteError::UnknownToken(token).into());
                }
                if !reserves.contains_key(&token) {
                    return Err(SetBoleError::NoReserve);
                }
                let bound = |text: Option<&str>| {
                    text.map_or(Ok(Change::Keep), |text| spot.price_bound(token, text))
                };
                let (min_px, max_px) = (bound(min_px)?, bound(max_px)?);
                let cap = match cap.map(amount).transpose()? {
                    None => Change::Keep,
                    Some(0) => Change::Clear,
                    Some(value) => Change::Set(value),
                };
                set_liquidator_token(&mut settings.liquidator_tokens, token, min_px, max_px, cap)?;
            }
        }
        Ok(())
    }
}
