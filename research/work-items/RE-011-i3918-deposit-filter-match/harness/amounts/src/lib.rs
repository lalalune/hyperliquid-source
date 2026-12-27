//! Signature stand-in for the token amount scaler at `0x434f910`; its body is not compared.
use alloy_primitives::U256;

/// Divides by ten to a positive exponent, multiplies by ten to a negative one.
#[inline(never)]
pub fn scaled(token: u64, exponent: i8, amount: U256) -> Option<u64> {
    let power = U256::from(10u64.checked_pow(u32::from(exponent.unsigned_abs()))?);
    let value = if exponent < 0 { amount.checked_mul(power)? } else { amount.checked_div(power)? };
    let value = u64::try_from(value).ok()?;
    (value < 0x0ccc_cccc_cccc_cccc && token != u64::MAX).then_some(value)
}
