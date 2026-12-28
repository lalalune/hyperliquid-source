// SPDX-License-Identifier: MIT
use err::*;
pub fn from_decimal(d: Dec, prec: u8) -> Result<std::num::NonZeroU64, L1Err> {
    let u = scaled(&d, 2, prec).map_err(|_| L1Err::BadPx)?;
    if u == 0 {
        return Err(L1Err::BadPx);
    }
    Ok(std::num::NonZeroU64::new(u).ok_or(L1Err::BadPx)?)
}
