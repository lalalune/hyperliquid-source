// SPDX-License-Identifier: MIT
//! Price scaler helper (separate CGU preserving its own `drop_in_place<Error>` `0x3d57b80`).
#![forbid(unsafe_code)]

use errm::{to_units, Decimal, Error, Round};
use std::num::NonZeroU64;

pub fn px(d: Decimal, digits: u8) -> Result<NonZeroU64, Error> {
    let v = to_units(d, Round::HalfEven, digits).map_err(|_| Error::E173)?;
    if v == 0 {
        return Err(Error::E173);
    }
    NonZeroU64::new(v).ok_or(Error::E173)
}
