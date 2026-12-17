//! RE-010, Linux x86-64 #115. Object probe for the signed exponent converter at 0x434f910.
#![forbid(unsafe_code)]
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
    if (amount.as_limbs()[1] | amount.as_limbs()[2] | amount.as_limbs()[3]) == 0 {
        std::hint::cold_path();
        Some(amount.as_limbs()[0])
    } else {
        None
    }
}
