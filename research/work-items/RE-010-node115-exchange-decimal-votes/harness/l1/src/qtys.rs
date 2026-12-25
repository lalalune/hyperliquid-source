// SPDX-License-Identifier: MIT
//! Conversions between decimals and integer quantities. Their callers live in other modules: the node inlined them
//! from another codegen unit (it calls that unit's copy of the error's drop glue).
use errm::{to_units, Error, Round};
use rust_decimal::{prelude::FromPrimitive, Decimal};
use std::num::NonZeroU64;

/// A price with `digits` decimals, rounded half to even; zero is refused.
pub fn px(d: Decimal, digits: u8) -> Result<NonZeroU64, Error> {
    let v = to_units(d, Round::HalfEven, digits).map_err(|_| Error::E173)?;
    if v == 0 {
        return Err(Error::E173);
    }
    NonZeroU64::new(v).ok_or(Error::E173)
}
