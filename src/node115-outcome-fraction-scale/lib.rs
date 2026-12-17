#![no_std]

//! Logical projection of the two fraction conversions in the node #115
//! outcome-settlement routine at `0x3bf2be0`.
//!
//! The evidence packet records the target-bound instruction and dataflow proof.
//! This module does not model its lookup or token-tag prerequisites.

/// One independently scaled integer and its target-defined complement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScaleProjection {
    pub value: u64,
    pub complement: u64,
}

/// The coarse conversion rejects values whose truncated integer exceeds 1000.
/// This descriptive Rust error does not claim the original native error type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoarseOutOfRange;

/// Multiplies the original input by 1000, truncates with native u64
/// saturation, then returns the value and `1000 - value` when value is <=1000.
pub fn coarse_scale(input: f64) -> Result<ScaleProjection, CoarseOutOfRange> {
    let value = scaled_u64(input * 1_000.0);
    if value > 1_000 {
        return Err(CoarseOutOfRange);
    }
    Ok(ScaleProjection {
        value,
        complement: 1_000 - value,
    })
}

/// Independently multiplies the original input by 100,000,000, truncates with
/// native u64 saturation, then returns `max(0, 100000000 - value)`.
pub fn fine_scale(input: f64) -> ScaleProjection {
    let value = scaled_u64(input * 100_000_000.0);
    ScaleProjection {
        value,
        complement: 100_000_000u64.saturating_sub(value),
    }
}

/// Project the product fields for the two fine-weight rows, assuming each
/// row reaches its write path. Each factor comes from its own helper result.
/// This does not decide whether either row is emitted.
pub fn fine_products(input: f64, first_factor: u64, second_factor: u64) -> [u64; 2] {
    let weights = fine_scale(input);
    [
        row_product(weights.value, first_factor),
        row_product(weights.complement, second_factor),
    ]
}

fn row_product(weight: u64, factor: u64) -> u64 {
    // Both native paths exclude even i64::MAX, and discard a nonzero high word.
    weight
        .checked_mul(factor)
        .filter(|&product| product < i64::MAX as u64)
        .unwrap_or(0)
}

fn scaled_u64(product: f64) -> u64 {
    if !product.is_finite() || product <= 0.0 {
        0
    } else if product >= 18_446_744_073_709_551_616.0 {
        u64::MAX
    } else {
        product as u64
    }
}

#[cfg(test)]
mod tests {
    use super::{CoarseOutOfRange, ScaleProjection, coarse_scale, fine_scale};

    #[test]
    fn fine_rows_exclude_the_signed_maximum_on_both_sides() {
        let limit = i64::MAX as u64 - 1;
        for (factor, expected) in [(limit, limit), (limit + 1, 0), (limit + 2, 0)] {
            assert_eq!(
                super::fine_products(0.00000001, factor, 3),
                [expected, 299_999_997]
            );
            assert_eq!(
                super::fine_products(0.99999999, 2, factor),
                [199_999_998, expected]
            );
        }
    }

    #[test]
    fn fine_rows_discard_overflow_even_with_a_small_low_word() {
        let factor = (1 << 63) + 1;
        assert_eq!(super::fine_products(0.00000002, factor, 1), [0, 99_999_998]);
        assert_eq!(super::fine_products(0.99999998, 1, factor), [99_999_998, 0]);
        assert_eq!(super::fine_products(1.0005, 2, factor), [200_100_000, 0]);
    }

    #[test]
    fn matches_the_packet_binary64_examples() {
        let input_0009 = f64::from_bits(0x3f4d_7dbf_487f_cb92);
        let input_10005 = f64::from_bits(0x3ff0_020c_49ba_5e35);
        let input_1001 = f64::from_bits(0x3ff0_0418_9374_bc6a);

        assert_eq!(
            coarse_scale(input_0009),
            Ok(ScaleProjection {
                value: 0,
                complement: 1_000,
            })
        );
        assert_eq!(
            fine_scale(input_0009),
            ScaleProjection {
                value: 90_000,
                complement: 99_910_000,
            }
        );
        assert_eq!(
            coarse_scale(input_10005),
            Ok(ScaleProjection {
                value: 1_000,
                complement: 0,
            })
        );
        assert_eq!(
            fine_scale(input_10005),
            ScaleProjection {
                value: 100_050_000,
                complement: 0,
            }
        );
        assert_eq!(
            coarse_scale(input_1001),
            Ok(ScaleProjection {
                value: 1_000,
                complement: 0,
            })
        );
        assert_eq!(
            fine_scale(input_1001),
            ScaleProjection {
                value: 100_099_999,
                complement: 0,
            }
        );
    }

    #[test]
    fn coarse_path_accepts_exact_limit_and_rejects_above_it() {
        assert_eq!(
            coarse_scale(1.0),
            Ok(ScaleProjection {
                value: 1_000,
                complement: 0,
            })
        );
        assert_eq!(coarse_scale(1.002), Err(CoarseOutOfRange));
    }

    #[test]
    fn nonfinite_and_negative_products_become_zero() {
        for input in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.5, -0.0] {
            assert_eq!(
                coarse_scale(input),
                Ok(ScaleProjection {
                    value: 0,
                    complement: 1_000,
                })
            );
            assert_eq!(
                fine_scale(input),
                ScaleProjection {
                    value: 0,
                    complement: 100_000_000,
                }
            );
        }
    }

    #[test]
    fn fine_value_saturates_at_u64_max_and_complement_at_zero() {
        assert_eq!(
            fine_scale(1.0e17),
            ScaleProjection {
                value: u64::MAX,
                complement: 0,
            }
        );
    }
}
