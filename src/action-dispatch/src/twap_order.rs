//! Node #115 arm 36. The inner order result is carried under success tag 4.
//! The continuation starts after the initial market guards.

use crate::{
    checks::Market,
    selection::{load, ActionView, Admission, DispatchError},
};
use action_wire::Address;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Debug)]
pub struct Settings {
    /// Exchange +0x39fd, tested by both 0x22e56a0 and 0x22e5c90.
    pub enabled: bool,
    /// Members of the perpetual halt set or positive spot checks at 0x3c11a70.
    pub halted: BTreeSet<Market>,
    /// Internal perpetual index to market record byte +0x1d.
    pub perp_decimals: BTreeMap<usize, u8>,
    /// First token of the spot pair to token record byte +0x48.
    pub spot_decimals: BTreeMap<usize, u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    pub p: String,
    pub a: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Details {
    pub trigger: Option<Trigger>,
    pub s: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub details: Option<Details>,
    pub market: Market,
    pub quantity: u64,
    pub lots: u64,
    pub minutes: u64,
    pub is_buy: bool,
    pub reduce_only: bool,
    pub randomize: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    SpotDisabled,
    Disabled,
    Duration(u64),
    Size,
    ZeroSize,
    Halted,
    SpotReduceOnly,
    SpotVault,
}

impl Rejection {
    pub const fn code(self) -> u16 {
        match self {
            Self::SpotDisabled => 0x108,
            Self::Disabled => 0xdd,
            Self::Duration(_) => 0xd1,
            Self::Size => 0x6a,
            Self::ZeroSize => 0x62,
            Self::Halted => 0x75,
            Self::SpotReduceOnly => 0x103,
            Self::SpotVault => 0x1d,
        }
    }
}

fn details(action: &ActionView<'_>) -> Result<Option<Details>, DispatchError> {
    // 0x29414fa..0x29415e5 tests the outer niche before reading the
    // second header. Empty strings remain distinct from absent fields.
    const NONE: u64 = 1 << 63;
    let first = load(action.bytes, 8, 8)?;
    if first == NONE + 1 {
        return Ok(None);
    }
    let copy = |at| {
        let bytes = action.bounded_string(at, u64::MAX)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| DispatchError::InvalidText(at))
    };
    let trigger = if first == NONE {
        None
    } else {
        Some(Trigger {
            p: copy(8)?,
            a: load(action.bytes, 0x20, 1)? != 0,
        })
    };
    let s = (load(action.bytes, 0x28, 8)? != NONE)
        .then(|| copy(0x28))
        .transpose()?;
    Ok(Some(Details { trigger, s }))
}

impl Admission<'_> {
    /// The outer error is a missing adapter input or failed resolution.
    /// The inner error belongs to the TWAP result, after shared admission.
    pub(crate) fn twap_order(
        &self,
        action: &ActionView<'_>,
        settings: &Settings,
        original: Address,
    ) -> Result<Result<Order, Rejection>, DispatchError> {
        let details = details(action)?;
        let quantity = load(action.bytes, 0x40, 8)?;
        let minutes = load(action.bytes, 0x48, 8)?;
        let asset = load(action.bytes, 0x50, 4)? as u32;
        let is_buy = load(action.bytes, 0x54, 1)? != 0;
        let reduce_only = load(action.bytes, 0x55, 1)? != 0;
        let randomize = load(action.bytes, 0x56, 1)? != 0;
        let market = self.selector.market(self.state, asset)?;
        if matches!(market, Market::Spot(_)) && self.selector.sends_disabled {
            return Ok(Err(Rejection::SpotDisabled));
        }
        if !settings.enabled {
            return Ok(Err(Rejection::Disabled));
        }
        // Both gates use the unsigned comparison of minutes - 10081
        // against -10076 at 0x22e56c5 and 0x22e5cb8.
        if !(5..=10_080).contains(&minutes) {
            return Ok(Err(Rejection::Duration(minutes)));
        }

        let &decimals = match market {
            Market::Perp(index) => settings.perp_decimals.get(&index),
            Market::Spot(index) => settings.spot_decimals.get(&self.state.spot.pairs[index][0]),
        }
        .ok_or(DispatchError::MissingSizeDecimals(market))?;
        // The inline perpetual check at 0x22e5788 and spot helper
        // 0x29aea00 both require an exact quotient, including for zero.
        let Some(power) = 8u8.checked_sub(decimals) else {
            return Ok(Err(Rejection::Size));
        };
        let scale = 10u64.pow(power.into());
        if !quantity.is_multiple_of(scale) {
            return Ok(Err(Rejection::Size));
        }
        let lots = quantity / scale;
        let spot = matches!(market, Market::Spot(_));
        // 0x2753851 ORs nonzero size with reduce-only. The spot path
        // at 0x22e7f91 has no such exception.
        if lots == 0 && (spot || !reduce_only) {
            return Ok(Err(Rejection::ZeroSize));
        }
        if settings.halted.contains(&market) {
            return Ok(Err(Rejection::Halted));
        }
        if spot {
            if reduce_only {
                return Ok(Err(Rejection::SpotReduceOnly));
            }
            // 0x22e7fe2 copies the original user for the +0xa18 search.
            if self.overrides.resolve(&original).is_some() {
                return Ok(Err(Rejection::SpotVault));
            }
        }
        Ok(Ok(Order {
            details,
            market,
            quantity,
            lots,
            minutes,
            is_buy,
            reduce_only,
            randomize,
        }))
    }
}
