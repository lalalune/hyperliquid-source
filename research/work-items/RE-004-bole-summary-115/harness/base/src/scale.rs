//! Arithmetic shared by the central credit and account-value branches.
//! The row writer has already checked the token and both decimal differences.

use std::num::NonZeroU128;

#[inline(always)]
fn scale((size, wei): (u8, u8)) -> u64 {
    wei.checked_sub(size)
        .and_then(|d| 10u64.checked_pow(d.into()))
        .filter(|n| *n != 0)
        .unwrap()
}

/// 0x434f790.
#[inline(always)]
pub(super) fn value(
    amount: u64,
    token: usize,
    price: u64,
    round_up: bool,
    decimals: impl FnOnce(usize) -> (u8, u8),
) -> Option<u64> {
    let factor = scale(decimals(token));
    let product = u128::from(amount) * u128::from(price);
    let denominator = NonZeroU128::new(u128::from(factor) * 100).unwrap();
    let mut quotient = product / denominator;
    if round_up && product % denominator != 0 {
        quotient += 1;
    }
    let value = u64::try_from(quotient).ok()?;
    (value < u64::MAX / 100).then_some(value)
}
