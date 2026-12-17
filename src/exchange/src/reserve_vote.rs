//! Borrow-lend reserve vote: the text-to-integer step of the three `vote_global.rs`
//! handlers `0x28cd7a0`, `0x538cd30` and `0x5397b50` in node #115, up to the call of
//! [`upsert_reserve`]. Numbers arrive as text and are parsed by `0x43099f0`.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::selection::HandlerContext;
use l1_shared::decimal_scaler::{
    scale_decimal_to_u64, scale_nonzero_w2, Decimal96, ScalerMode, TAG_WRAPPER_REFUSED,
};
use node115_assets::{meta::MetaError, SpotAsset, SpotMeta, Token};
use node115_element_builder::{upsert_reserve, Change, Reserve, ReservePatch};

use crate::bole_reserve::{YearlyRateCurve, BOLE_SCALE};

/// Longest accepted number, in bytes (`0x46c7f8f`, `0x44932eb`, `0x28d6e52`).
pub const MAX_NUMBER_LEN: usize = 100;

/// Smallest LTV other than zero: 0.2 (`0x4592d8`).
pub const MIN_LTV: u64 = BOLE_SCALE / 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveVoteError {
    /// `0xfa` with the token: it is outside the token table.
    UnknownToken(u64),
    /// `0xfa` without a payload: the token lists no pair quoted in token 0.
    NoUsdcPair,
    /// `0x158`: a number longer than [`MAX_NUMBER_LEN`].
    TooLong,
    /// `0xb0`: not a number, or too large for a 96-bit decimal.
    NotANumber,
    /// `0xad`: a nonzero bound that scales to zero, below zero or out of range.
    BoundOutOfRange,
    /// `0x154`: a cap at or above [`node115_element_builder::CAP_LIMIT`].
    CapOutOfRange,
    /// `0xf1` with subtype `0x0c`: an invalid LTV or rate curve, or a patch that
    /// [`upsert_reserve`] refuses.
    Rejected,
    /// Where the target panics on inconsistent metadata.
    Metadata(MetaError),
}

impl ReserveVoteError {
    /// The result tag written by the handler, or `None` where it panics.
    pub fn status(&self) -> Option<u16> {
        Some(match self {
            Self::UnknownToken(_) | Self::NoUsdcPair => 0xfa,
            Self::TooLong => 0x158,
            Self::NotANumber => 0xb0,
            Self::BoundOutOfRange => TAG_WRAPPER_REFUSED,
            Self::CapOutOfRange => 0x154,
            Self::Rejected => 0xf1,
            Self::Metadata(_) => return None,
        })
    }
}

impl From<MetaError> for ReserveVoteError {
    fn from(error: MetaError) -> Self {
        Self::Metadata(error)
    }
}

use ReserveVoteError::*;

/// The 0xf0-byte vote. An absent field leaves the stored value unchanged.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReserveVote<'a> {
    /// `+0x00`, `+0x10`, `+0x20` and `+0x30`, each a tag and a value.
    pub borrow_mint_cap: Option<u64>,
    pub supply_mint_cap: Option<u64>,
    pub borrow_user_mint_cap: Option<u64>,
    pub supply_user_mint_cap: Option<u64>,
    /// `+0x40`, a fraction.
    pub ltv: Option<&'a str>,
    /// `+0x58`: base, maximum and kink rate, then optimal utilization, as fractions.
    pub rate_curve: Option<[&'a str; 4]>,
    /// `+0xb8`, a price in token 0.
    pub min_oracle_px: Option<&'a str>,
    /// `+0xd0`, a price in token 0.
    pub max_oracle_px: Option<&'a str>,
    /// `+0xe8`.
    pub token: u64,
}

/// The state read by the conversions. `token_spots` holds the pairs listed in each row
/// of the token table (`+0x58`).
#[derive(Clone, Copy, Debug)]
pub struct SpotView<'a> {
    pub meta: &'a SpotMeta,
    pub token_spots: &'a [Vec<usize>],
    /// Raw prices by token, at `+0x288` of the metadata.
    pub prices: &'a BTreeMap<u64, u64>,
}

pub(crate) fn number(text: &str) -> Result<Decimal96, ReserveVoteError> {
    if text.len() > MAX_NUMBER_LEN {
        return Err(TooLong);
    }
    HandlerContext::decimal(text).map_err(|_| NotANumber)
}

/// `0x42151f0`: a nonnegative decimal with at most 14 decimal places, times `10^14`.
fn fraction(value: Decimal96) -> Result<u64, ReserveVoteError> {
    scale_decimal_to_u64(value, ScalerMode::Exact, 14)
        .map(|scaled| scaled.value)
        .map_err(|_| Rejected)
}

/// The text of a nonnegative fraction, scaled by `10^14`.
pub(crate) fn fraction_text(text: &str) -> Result<u64, ReserveVoteError> {
    fraction(number(text)?)
}

/// `0x4215700`: zero removes the LTV, any other value must be within 0.2 and 1. The
/// target also derives a second fraction, `(1 + ltv) / 2`, or `2 ltv / (1 + ltv)` below
/// one half, and requires 0.2 of it too. Every LTV in the range satisfies that.
pub fn ltv(text: &str) -> Result<Change, ReserveVoteError> {
    match fraction_text(text)? {
        0 => Ok(Change::Clear),
        ltv @ MIN_LTV..=BOLE_SCALE => Ok(Change::Set(ltv)),
        _ => Err(Rejected),
    }
}

/// `0x4493270`. Rates may exceed 1; they must not fall as utilization rises.
pub fn rate_curve(text: [&str; 4]) -> Result<YearlyRateCurve, ReserveVoteError> {
    let mut words = [0; 4];
    for (word, text) in words.iter_mut().zip(text) {
        *word = fraction_text(text)?;
    }
    let [base_rate, max_rate, kink_rate, optimal_utilization] = words;
    if optimal_utilization > BOLE_SCALE || base_rate > kink_rate || kink_rate > max_rate {
        return Err(Rejected);
    }
    Ok(YearlyRateCurve {
        base_rate,
        max_rate,
        kink_rate,
        optimal_utilization,
    })
}

impl SpotView<'_> {
    /// `0x46c8670`, used for the bounds of a backstop liquidator token: zero clears the bound and
    /// any other price is scaled by the first listed pair quoted in token 0, rounding
    /// half to even. The base decimals are those of the pair, not of `token`.
    pub fn price_bound(&self, token: u64, text: &str) -> Result<Change, ReserveVoteError> {
        let value = number(text)?;
        if value.mantissa == 0 {
            return Ok(Change::Clear);
        }
        let digits = self.usdc_price_decimals(token)?.ok_or(NoUsdcPair)?;
        scale_nonzero_w2(value, digits)
            .map(Change::Set)
            .map_err(|_| BoundOutOfRange)
    }

    /// The price decimals of the first listed pair quoted in token 0, if there is one.
    pub(crate) fn usdc_price_decimals(&self, token: u64) -> Result<Option<u8>, MetaError> {
        let len = self.token_spots.len();
        let listed = usize::try_from(token)
            .ok()
            .and_then(|token| self.token_spots.get(token))
            .ok_or(MetaError::SpotTokenOutOfBounds { token, len })?;
        for &pair in listed {
            let row = self.meta.universe.get(pair);
            let row = row.ok_or(MetaError::SpotPairOutOfBounds {
                pair: pair as u64,
                len: self.meta.universe.len(),
            })?;
            if row.quote == Token(0) {
                return self
                    .meta
                    .pair_price_decimals(SpotAsset(pair as u64))
                    .map(Some);
            }
        }
        Ok(None)
    }

    /// `0x46c7f50`: as [`Self::price_bound`], but every nonzero number for token 0 is
    /// stored as 1, even a negative one.
    pub fn reserve_bound(&self, token: u64, text: &str) -> Result<Change, ReserveVoteError> {
        if token != 0 {
            return self.price_bound(token, text);
        }
        Ok(if number(text)?.mantissa == 0 {
            Change::Clear
        } else {
            Change::Set(1)
        })
    }

    /// `0x3c48800`. A token without a price gets the raw value of a price of 1.
    fn price(&self, token: u64) -> Result<u64, MetaError> {
        match self.prices.get(&token) {
            Some(&price) => Ok(price),
            None => self.meta.usdc_wei_per_base_sz(Token(token)),
        }
    }
}

impl ReserveVote<'_> {
    /// The patch passed to [`upsert_reserve`]. The order of the steps decides which error
    /// is reported.
    pub fn patch(
        &self,
        spot: &SpotView<'_>,
        now: [u32; 3],
    ) -> Result<ReservePatch, ReserveVoteError> {
        let token = self.token;
        if token >= spot.meta.tokens.len() as u64 {
            return Err(UnknownToken(token));
        }
        let bound = |text: Option<&str>| {
            text.map_or(Ok(Change::Keep), |text| spot.reserve_bound(token, text))
        };
        let mut patch = ReservePatch {
            ltv: self.ltv.map_or(Ok(Change::Keep), ltv)?,
            rate_curve: self
                .rate_curve
                .map(rate_curve)
                .transpose()?
                .map(|c| [c.base_rate, c.max_rate, c.kink_rate, c.optimal_utilization]),
            borrow_mint_cap: self.borrow_mint_cap,
            supply_mint_cap: self.supply_mint_cap,
            borrow_user_mint_cap: self.borrow_user_mint_cap,
            supply_user_mint_cap: self.supply_user_mint_cap,
            now,
            ..Default::default()
        };
        if !patch.caps_in_range() {
            return Err(CapOutOfRange);
        }
        patch.min_oracle_px = bound(self.min_oracle_px)?;
        patch.max_oracle_px = bound(self.max_oracle_px)?;
        patch.oracle_px = spot.price(token)?;
        Ok(patch)
    }

    /// The whole vote. An error leaves `reserves` unchanged.
    pub fn apply(
        &self,
        spot: &SpotView<'_>,
        now: [u32; 3],
        quote_tokens: &BTreeSet<u64>,
        reserves: &mut BTreeMap<u64, Reserve>,
    ) -> Result<(), ReserveVoteError> {
        let patch = self.patch(spot, now)?;
        upsert_reserve(reserves, self.token, quote_tokens, &patch).map_err(|_| Rejected)
    }
}
