// Decimal schedule experiment following the eager fallback in PR 11558.
// Dec16, scale_core and Err112 are the original partial probe's ABI models.
use l1_shared_decimal_w2_dep::{scale_core, Dec16, Err112};
use std::num::NonZeroU64;

#[inline(never)]
pub fn decimal_scaler_w2(decimal: &Dec16, scale: u8) -> Result<u64, Err112> {
    let amount = scale_core(decimal, 2, scale).map_err(|_| Err112::V173)?;
    let zero_error = Err112::V173;
    match amount {
        0 => Err(zero_error),
        _ => NonZeroU64::new(amount)
            .map(NonZeroU64::get)
            .ok_or(zero_error),
    }
}
