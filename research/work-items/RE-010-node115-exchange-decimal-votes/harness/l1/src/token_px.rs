// SPDX-License-Identifier: MIT
//! Prices of a token in votes.
use crate::{qtys::px, spot_meta::SpotMeta};
use errm::{parse_decimal, Error, Unchecked};
use rust_decimal::Decimal;
use std::num::NonZeroU64;

pub enum Update {
    Keep,
    Clear,
    Set(NonZeroU64),
}

/// 0x46c8670: no text keeps the bound and zero clears it. Any other price is scaled to the decimals of the token's
/// first USDC pair.
pub fn px_bound(text: Option<Unchecked<String>>, token: u64, meta: &SpotMeta) -> Result<Update, Error> {
    Ok(match text {
        None => Update::Keep,
        Some(text) => {
            let d = parse_decimal(text.get()?)?;
            if d == Decimal::ZERO {
                Update::Clear
            } else {
                let pair = meta.usdc_pair(token).ok_or(Error::E250)?;
                Update::Set(px(d, meta.px_decimals(pair))?)
            }
        }
    })
}

/// 0x46c7f50: like `px_bound`, but token 0 (USDC) always gets the raw price 1.
pub fn px_or_one(text: Option<Unchecked<String>>, token: u64, meta: &SpotMeta) -> Result<Update, Error> {
    Ok(match text {
        None => Update::Keep,
        Some(text) => {
            let d = parse_decimal(text.get()?)?;
            if d == Decimal::ZERO {
                Update::Clear
            } else if token == 0 {
                Update::Set(NonZeroU64::MIN)
            } else {
                let pair = meta.usdc_pair(token).ok_or(Error::E250)?;
                Update::Set(px(d, meta.px_decimals(pair))?)
            }
        }
    })
}
