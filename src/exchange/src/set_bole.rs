//! The setting variants of the `SetBole` vote in node #115, in the three
//! `vote_global.rs` handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50`.
//! [`crate::reserve_vote`] has the `Reserve` variant.
//!
//! Offsets are within the exchange state. Settings whose meaning is not established are
//! named by their offset.

use std::collections::BTreeMap;

use std::num::NonZeroU64;

use action_dispatch::{
    account_preparation::borrow_lend::Settings as BorrowLendSettings, account_windows::Limits,
    accounts::decimal_f64,
};
use action_wire::user::{nested::global::GlobalVote, BorrowLendOperation};
use l1_shared::decimal_scaler::{scale_decimal_to_u64, ScalerMode};
use node115_element_builder::{Change, Reserve, CAP_LIMIT};

use crate::bole_position::UserPositions;
use crate::bole_reserve::{
    shares_to_wei_ceil, shares_to_wei_floor, BoleMathError, BoleReserve, YearlyRateCurve,
    BOLE_SCALE,
};
use crate::reserve_vote::{
    fraction_text, number, ReserveVote, ReserveVoteError, SpotView, MAX_NUMBER_LEN,
};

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
    /// `+0x670`, in seconds. See [`backstop_order_size`].
    pub time_constant: Option<f64>,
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
    /// See [`crate::liquidation_scan::mark_liquidator`].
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

/// The comment on each variant is the first word of the vote. Word 10 is [`TestnetAction`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetBole<'a> {
    /// 2
    Enabled(bool),
    /// 4
    TimeConstant(Option<&'a str>),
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
    /// 18. DD.adl holds t and w.
    Adl { token: u64, amount: u64 },
    /// 19. DD.ri holds t and s.
    ResetIndex { token: u64, side: Side },
}

/// The three execution paths for the 18 DD payloads in node #115. Reserve
/// updates require accrual state. Testnet actions use the user's operation
/// handler. The other variants can go directly to [`SetBole::apply`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoleVote<'a> {
    Set(SetBole<'a>),
    Reserve(ReserveVote<'a>),
    Testnet(TestnetAction<'a>),
}

impl<'a> BoleVote<'a> {
    /// Project the decoded payload without checking it early. In particular
    /// RateLimit can commit a prefix of its fields before a later error.
    pub fn from_global(vote: &GlobalVote<'a>) -> Option<Self> {
        use GlobalVote as V;
        let change = match vote {
            V::DD_e(enabled) => SetBole::Enabled(*enabled),
            V::DD_r(r) => {
                return Some(Self::Reserve(ReserveVote {
                    token: r.t,
                    borrow_mint_cap: r.b,
                    supply_mint_cap: r.s,
                    borrow_user_mint_cap: r.ub,
                    supply_user_mint_cap: r.us,
                    ltv: r.l,
                    rate_curve: r
                        .y
                        .as_ref()
                        .map(|y| [y.min_rate, y.max_rate, y.kink_rate, y.kink_utilization]),
                    // The reader places Mp at +0xb8 and mp at +0xd0.
                    min_oracle_px: r.upper_mp,
                    max_oracle_px: r.mp,
                }));
            }
            V::DD_b(text) => SetBole::TimeConstant(*text),
            V::DD_btp(v) => SetBole::BackstopLiquidatorTokenParams {
                token: v.t,
                min_px: v.p,
                max_px: v.upper_p,
                cap: v.c,
            },
            V::DD_P(value) => SetBole::BlockBorrow(*value),
            V::DD_Ps(value) => SetBole::RequireSupplyLiquidity(*value),
            V::DD_mu(value) => SetBole::Flag6f0(*value),
            V::DD_f(value) => SetBole::Fraction6e8(value),
            V::DD_t(t) => {
                return Some(Self::Testnet(TestnetAction {
                    user: t.u,
                    token: t.a.token,
                    operation: t.a.operation,
                    amount: t.a.amount,
                }));
            }
            V::DD_dp(value) => SetBole::Flag7b8(*value),
            V::DD_du(value) => SetBole::Flag7b9(*value),
            V::DD_pmv(value) => SetBole::Amount790(*value),
            V::DD_pma(value) => SetBole::Amount798(*value),
            V::DD_pmu(value) => SetBole::Amount788(*value),
            V::DD_rl(r) => SetBole::RateLimit(RateLimit {
                account_maxima: [r.pmdl, r.pmln],
                account_second_period_ms: r.pmbm,
                global_maximum: r.ubgln,
                global_period_ms: r.ubglm,
                user_maximum: r.ubuln,
                user_period_ms: r.ubulm,
            }),
            V::DD_mbs(value) => SetBole::Amount7b0(*value),
            V::DD_adl(v) => SetBole::Adl {
                token: v.t,
                amount: v.w,
            },
            V::DD_ri(v) => SetBole::ResetIndex {
                token: v.t,
                side: if v.s { Side::Supply } else { Side::Borrow },
            },
            _ => return None,
        };
        Some(Self::Set(change))
    }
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
    /// `0x154` without a value: the time constant is below zero.
    NegativeTimeConstant,
    /// `0x91`: [`TestnetAction`] is refused on mainnet.
    Mainnet,
    /// The result tag for an amount that cannot be scaled. It is `0x172` for zero.
    Amount(u16),
    /// `0xf1` with subtype 0: the token has no reserve.
    NoReserve,
    /// `0xf1` with subtype 11, from [`write_off`].
    IndexTooLow,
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

/// `0x22d9600`, then `0x421e630`.
fn time_constant(text: &str) -> Result<f64, SetBoleError> {
    if text.len() > MAX_NUMBER_LEN {
        return Err(ReserveVoteError::TooLong.into());
    }
    let value = decimal_f64(text).map_err(|_| ReserveVoteError::NotANumber)?;
    if value < 0.0 {
        return Err(SetBoleError::NegativeTimeConstant);
    }
    Ok(value)
}

/// The chain byte of mainnet, at `0x28d662e`.
pub const MAINNET: u8 = 3;

/// Word 10 of the vote: a borrow-lend action made for a user, on any chain but mainnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestnetAction<'a> {
    pub user: [u8; 20],
    /// When absent, the operation chooses the amount.
    pub amount: Option<&'a str>,
    pub token: u64,
    pub operation: BorrowLendOperation,
}

/// The arguments of `0x2c74e40`, which also serves the users' own borrow-lend actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BorrowLendCall {
    pub user: [u8; 20],
    pub amount: Option<u64>,
    pub token: u64,
    pub operation: BorrowLendOperation,
}

impl TestnetAction<'_> {
    /// The call that the vote makes. Its result is the result of the vote.
    pub fn call(&self, chain: u8, spot: &SpotView<'_>) -> Result<BorrowLendCall, SetBoleError> {
        if chain == MAINNET {
            return Err(SetBoleError::Mainnet);
        }
        let row = usize::try_from(self.token).ok();
        let row = row.and_then(|token| spot.meta.tokens.get(token));
        let row = row.ok_or(ReserveVoteError::UnknownToken(self.token))?;
        let scale = |text| {
            let value = number(text)?;
            if value.mantissa == 0 {
                return Err(SetBoleError::Amount(0x172));
            }
            scale_decimal_to_u64(value, ScalerMode::Exact, row.wei_decimals)
                .map(|scaled| scaled.value)
                .map_err(SetBoleError::Amount)
        };
        Ok(BorrowLendCall {
            user: self.user,
            amount: self.amount.map(scale).transpose()?,
            token: self.token,
            operation: self.operation,
        })
    }
}

/// The largest value of a backstop order, at `0x276e8dc`.
pub const MAX_BACKSTOP_VALUE: u64 = 50_000_000_000_000;

/// The size of the order that `0x276e8c0` places for the system address, or `None` for no
/// order. `size` is what the caller wants to trade and must be below `2^63`. `min_value` is
/// the smallest order value of the pair, from `0x3d1a070`.
///
/// Each interval trades about `1 - exp(-interval_s / time_constant)` of the size, from the
/// first three terms of the series. Without a time constant, or with one shorter than the
/// interval, it trades all of it. An order is raised to 1.2 times the smallest value, even
/// beyond `size` and the cap.
pub fn backstop_order_size(
    time_constant: Option<f64>,
    interval_s: f64,
    size: u64,
    px: NonZeroU64,
    min_value: u64,
) -> Option<u64> {
    let whole = |value: f64| (value as i64).max(0) as u64;
    let part = match time_constant {
        Some(constant) if constant >= interval_s => {
            let x = -interval_s / constant;
            // Zero over zero is not a number, and `min` makes it 1.
            (1.0 - (x * x * 0.5 + (x + 1.0))).min(1.0)
        }
        _ => 1.0,
    };
    let capped = whole(part * size as f64).min(MAX_BACKSTOP_VALUE / px);
    let least = whole(min_value as f64 * 1.2).div_ceil(px.get());
    Some(capped.max(least)).filter(|size| *size != 0)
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

/// The address whose borrow [`write_off`] charges to the suppliers, at `0x369be81`.
pub const SYSTEM_USER: [u8; 20] = [0xbb; 20];

/// The lowest supply index [`write_off`] may leave, at `0x369c23f`.
pub const MIN_WRITE_OFF_INDEX: u64 = BOLE_SCALE / 2;

/// The subtype that the vote reports with `0xf1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOffError {
    /// 11: the supply index would fall below [`MIN_WRITE_OFF_INDEX`].
    IndexTooLow,
    /// 12: any other failure.
    Rejected,
}

pub(crate) fn protocol_equity(reserve: &Reserve) -> Result<u64, BoleMathError> {
    let [base_rate, max_rate, kink_rate, optimal_utilization] = reserve.rate_curve;
    let [pool_cash_wei, realized_protocol_fee_wei, pending_protocol_fee_wei] = reserve.balances;
    BoleReserve {
        oracle_px: reserve.oracle_px,
        pool_cash_wei,
        realized_protocol_fee_wei,
        pending_protocol_fee_wei,
        total_borrow_shares: reserve.borrow_state.total_shares,
        borrow_index: reserve.borrow_state.index,
        total_supply_shares: reserve.supply_state.total_shares,
        supply_index: reserve.supply_state.index,
        rate_curve: YearlyRateCurve {
            base_rate,
            max_rate,
            kink_rate,
            optimal_utilization,
        },
        last_accrual_ms: 0, // equity does not depend on it
    }
    .protocol_equity_and_solvency_check()
}

/// `0x369be70` and its write-back `0x369a3d0`. Writes off up to `amount` of the system
/// user's borrow and lowers the supply index so that the suppliers pay for it. The pool's
/// cash does not change. Returns whether anything was written off; a refusal changes
/// nothing.
pub fn write_off(
    reserves: &mut BTreeMap<u64, Reserve>,
    users: &mut BTreeMap<[u8; 20], UserPositions>,
    token: u64,
    amount: u64,
) -> Result<bool, WriteOffError> {
    use WriteOffError::Rejected;
    if amount == 0 {
        return Ok(false);
    }
    let reserve = reserves.get_mut(&token).ok_or(Rejected)?;
    let equity = protocol_equity(reserve).map_err(|_| Rejected)?;
    let ratio = |value: u64, by: u64, over: u64| {
        let scaled = (u128::from(value) * u128::from(by)).checked_div(u128::from(over));
        scaled.and_then(|scaled| u64::try_from(scaled).ok())
    };
    let index = reserve.borrow_state.index;
    let shares = ratio(amount, BOLE_SCALE, index).ok_or(Rejected)?;
    let position = users
        .get_mut(&SYSTEM_USER)
        .and_then(|held| held.get_mut(&token));
    let held = position.as_ref().map_or(0, |held| held.borrow.shares);
    let owed = shares_to_wei_ceil(held, index);
    let (shares, amount) = if shares < held {
        (shares, amount)
    } else {
        (held, owed.map_err(|_| Rejected)?)
    };

    let mut after = *reserve;
    let total = &mut after.borrow_state.total_shares;
    *total = total.checked_sub(shares).ok_or(Rejected)?;
    let cash = &mut after.balances[0];
    *cash = cash.saturating_add(amount);
    let Some(position) = position.filter(|_| amount != 0) else {
        return Ok(false);
    };
    let remaining = held - shares;
    let carried = ratio(position.borrow.carried, remaining, held).ok_or(Rejected)?;
    // 0x36945b0 converts the debt on both sides of the write-off, then compares equity.
    owed.map_err(|_| Rejected)?;
    if protocol_equity(&after).map_err(|_| Rejected)? < equity {
        return Err(Rejected);
    }

    let supply = &mut after.supply_state;
    let cut = (u128::from(amount) * u128::from(BOLE_SCALE))
        .checked_next_multiple_of(u128::from(supply.total_shares))
        .ok_or(Rejected)?
        / u128::from(supply.total_shares);
    supply.index = u64::try_from(cut)
        .ok()
        .and_then(|cut| supply.index.checked_sub(cut))
        .ok_or(Rejected)?;
    after.balances[0] = after.balances[0].checked_sub(amount).ok_or(Rejected)?;
    if after.supply_state.index < MIN_WRITE_OFF_INDEX {
        return Err(WriteOffError::IndexTooLow);
    }
    *reserve = after;
    position.borrow.carried = carried;
    position.borrow.shares = remaining;
    Ok(true)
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
            Self::TimeConstant(text) => {
                settings.time_constant = text.map(time_constant).transpose()?;
            }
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
            // The supply index is reset after the write-off is stored. If that fails, the
            // vote is refused but the write-off stays.
            Self::Adl { token, amount: cut } => {
                if token >= spot.meta.tokens.len() as u64 {
                    return Err(ReserveVoteError::UnknownToken(token).into());
                }
                if !reserves.contains_key(&token) {
                    return Err(SetBoleError::NoReserve);
                }
                let changed = write_off(reserves, users, token, amount(cut)?);
                if changed.map_err(|error| match error {
                    WriteOffError::IndexTooLow => SetBoleError::IndexTooLow,
                    WriteOffError::Rejected => ReserveVoteError::Rejected.into(),
                })? {
                    reset_index(reserves, users, token, Side::Supply)
                        .map_err(|_| ReserveVoteError::Rejected)?;
                }
            }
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
