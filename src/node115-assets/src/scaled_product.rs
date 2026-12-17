//! Integer product/divisor kernel from #115 0x3c201e0. MIT.
use core::num::NonZeroU64;

/// Zero includes both a rounded-down zero and an unrepresentable result.
/// On product overflow, divide an exactly divisible operand first; failing
/// that, truncate the larger operand before multiplying by the smaller one.
#[inline]
pub(crate) fn scaled_product(mut a: u64, mut b: u64, divisor: NonZeroU64) -> u64 {
    'unavailable: {
        let result = match a.checked_mul(b) {
            Some(product) => product / divisor,
            None => {
                if a % divisor == 0 {
                    a /= divisor;
                } else if b % divisor == 0 {
                    b /= divisor;
                } else {
                    let larger = a.max(b) / divisor;
                    b = a.min(b);
                    a = larger;
                }
                match a.checked_mul(b) {
                    Some(product) => product,
                    None => break 'unavailable,
                }
            }
        };
        if result == 0 {
            break 'unavailable;
        }
        return result;
    }
    0
}
