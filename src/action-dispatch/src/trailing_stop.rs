//! #115 arm 89, through the request passed to 0x2c2c5c0 and 0x5569000.
//! The quantity is expressed in lots. Both prices are expressed in ticks.

use crate::{
    accounts::builder_fee,
    checks::Market,
    selection::{load, ActionView, Admission, DispatchError, HandlerContext},
};
use l1_shared::decimal_scaler::{
    scale_decimal_to_u64, scale_perp_w4, Decimal96, ScalerMode, TAG_SCALER_REFUSED,
};
use rust_decimal::Decimal;
use DispatchError::Rejected;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retracement {
    /// 0x421e240 scales a percentage by 1,000.
    Percent(u64),
    Price(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Order {
    pub retracement: Retracement,
    pub perp: usize,
    pub lots: u64,
    /// Zero denotes an absent price. A supplied price must round to at least one tick.
    pub activation: u64,
    /// The native request stores the inverse of isBuy at +0x28.
    pub is_sell: bool,
    pub reduce_only: bool,
}

// 0x1506710 formats a binary64 with eight fractional digits, trims the
// fractional zeros and decimal point, and folds "-0" to "0".
#[inline(never)]
fn wire_size(value: f64) -> String {
    let mut text = format!("{value:.precision$}", precision = 8);
    while text.ends_with('0') {
        text.pop();
    }
    if text.ends_with('.') {
        text.pop();
    }
    if text == "-0" {
        return "0".to_owned();
    }
    text
}

// 0x3be4ba0 compares two formatted values before requesting exact scaling.
// A successful decimal parse alone is insufficient here.
fn quantity(text: &str) -> Result<u64, DispatchError> {
    let bad = Rejected(TAG_SCALER_REFUSED);
    let decimal = Decimal::from_str_exact(text).map_err(|_| bad)?;
    let value = text.parse::<f64>().map_err(|_| bad)?;
    if wire_size(value) != decimal.normalize().to_string() {
        return Err(bad);
    }
    let input = Decimal96 {
        negative: decimal.is_sign_negative(),
        scale: decimal.scale() as u8,
        mantissa: decimal.mantissa().unsigned_abs(),
    };
    Ok(scale_decimal_to_u64(input, ScalerMode::Exact, 8)
        .map_err(Rejected)?
        .value)
}

fn price(text: &str, decimals: u8) -> Result<u64, DispatchError> {
    let decimal = HandlerContext::decimal(text)?;
    // The native metadata routines panic for size decimals above six.
    scale_perp_w4(decimal, decimals)
        .ok_or(DispatchError::InvalidReference(0x1d))?
        .map_err(Rejected)
}

impl Admission<'_> {
    pub(crate) fn trailing_stop(
        &self,
        action: &ActionView<'_>,
        context: &HandlerContext,
    ) -> Result<Order, DispatchError> {
        if !context.trailing_stop_enabled {
            return Err(Rejected(0xdf));
        }
        let asset = load(action.bytes, 0x58, 4)? as u32;
        let market = self.selector.market(self.state, asset)?;
        let Market::Perp(perp) = market else {
            return Err(DispatchError::PerpOnly("Placing trailing stop orders"));
        };

        let size = quantity(action.text(0x28)?)?;
        let &decimals = context
            .twap
            .perp_decimals
            .get(&perp)
            .ok_or(DispatchError::MissingSizeDecimals(market))?;
        let power = 8u8.checked_sub(decimals).ok_or(Rejected(0x6a))?;
        let scale = 10u64.pow(power.into());
        if !size.is_multiple_of(scale) {
            return Err(Rejected(0x6a));
        }
        if size < scale {
            return Err(Rejected(0x62));
        }

        // Activation is evaluated first, including for percentage retracements.
        let activation = if load(action.bytes, 0x40, 8)? == 1 << 63 {
            0
        } else {
            price(action.text(0x40)?, decimals)?
        };
        let retracement = match load(action.bytes, 8, 8)? {
            0 => {
                let amount = builder_fee(action.text(0x10)?)?;
                if !(1..=50_000).contains(&amount) {
                    return Err(Rejected(0xde));
                }
                Retracement::Percent(amount)
            }
            1 => Retracement::Price(price(action.text(0x10)?, decimals)?),
            _ => return Err(DispatchError::InvalidReference(8)),
        };
        Ok(Order {
            retracement,
            perp,
            lots: size / scale,
            activation,
            is_sell: load(action.bytes, 0x5c, 1)? == 0,
            reduce_only: load(action.bytes, 0x5d, 1)? != 0,
        })
    }
}
