//! Separate object-only experiment for the 0x434f910 calling convention.
use ruint::aliases::U256;

#[inline(never)]
fn product(a: U256, b: U256) -> (U256, bool) {
    a.overflowing_mul(b)
}

pub fn convert(_context: u64, exponent: i8, value: U256) -> Option<u64> {
    let factor = U256::from(10u64.checked_pow(u32::from(exponent.unsigned_abs()))?);
    let amount = if exponent < 0 {
        let (output, overflow) = product(value, factor);
        if overflow {
            return None;
        }
        output
    } else {
        value.checked_div(factor)?
    };
    if amount >= U256::from(0x0ccc_cccc_cccc_ccccu64) {
        return None;
    }
    u64::try_from(amount).ok()
}
