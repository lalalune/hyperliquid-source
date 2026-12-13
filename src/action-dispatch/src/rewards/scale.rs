//! Arithmetic shared by the central credit and account-value branches.
//! The row writer has already checked the token and both decimal differences.

use std::num::{NonZeroU128, NonZeroU64};

#[inline(always)]
fn scale((size, wei): (u8, u8)) -> u64 {
    wei.checked_sub(size)
        .and_then(|d| 10u64.checked_pow(d.into()))
        .filter(|n| *n != 0)
        .unwrap()
}

/// 0x434f660. On overflow, truncate the amount before multiplying.
#[inline(always)]
pub(crate) fn entry(
    amount: u64,
    token: usize,
    price: u64,
    decimals: impl FnOnce(usize) -> (u8, u8),
) -> Option<u64> {
    let divisor = NonZeroU64::new(if token == 0 {
        1
    } else {
        scale(decimals(token))
    })
    .unwrap();
    amount
        .checked_mul(price)
        .map(|product| product / divisor)
        .or_else(|| (amount / divisor).checked_mul(price))
}

/// 0x434f790. Unlike the entry conversion this lookup includes token zero.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_zero_bypasses_metadata_and_value_zero_uses_it() {
        assert_eq!(entry(7, 0, 3, |_| panic!()), Some(21));
        assert_eq!(value(1999, 0, 1, false, |_| (0, 1)), Some(1));
        assert_eq!(value(1999, 0, 1, true, |_| (0, 1)), Some(2));
        assert_eq!(value(2000, 0, 1, true, |_| (0, 1)), Some(2));
        assert_eq!(value(u64::MAX, 1, u64::MAX, true, |_| (0, 0)), None);
    }
}
