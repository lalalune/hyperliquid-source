// SPDX-License-Identifier: MIT
// Target-grounded boundary and adversarial tests for node115-decimal96-conversion
// (0x63efe40; SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_decimal96_conversion::{Decimal96, InvalidScale};

#[test]
fn scale_domain_accepts_0_through_28_and_rejects_above_28() {
    for scale in 0..=28 {
        assert!(Decimal96::new(1, 0, scale, false).is_ok());
    }
    for bad in [29_u8, 30, 128, u8::MAX] {
        assert_eq!(Decimal96::new(0, 0, bad, false), Err(InvalidScale));
    }
}

#[test]
fn scale_zero_handles_signed_zero_and_max_96bit_coefficient() {
    let pos_zero = Decimal96::new(0, 0, 0, false).unwrap().to_f64();
    let neg_zero = Decimal96::new(0, 0, 0, true).unwrap().to_f64();
    assert_eq!(pos_zero, 0.0);
    assert_eq!(neg_zero, 0.0);

    let max_pos = Decimal96::new(u64::MAX, u32::MAX, 0, false).unwrap().to_f64();
    let max_neg = Decimal96::new(u64::MAX, u32::MAX, 0, true).unwrap().to_f64();
    assert!(max_pos.is_finite() && max_pos > 7.9e28);
    assert_eq!(max_neg, -max_pos);
}

#[test]
fn scale_28_and_negative_fraction_symmetry() {
    let tiny = Decimal96::new(1, 0, 28, false).unwrap().to_f64();
    let neg_tiny = Decimal96::new(1, 0, 28, true).unwrap().to_f64();
    assert!((tiny - 1e-28).abs() < 1e-42);
    assert_eq!(neg_tiny, -tiny);

    // Exact integer with nonzero scale (remainder == 0 skips the rescaling branch).
    let exact = Decimal96::new(5000, 0, 3, false).unwrap().to_f64();
    assert_eq!(exact, 5.0);
    let exact_neg = Decimal96::new(5000, 0, 3, true).unwrap().to_f64();
    assert_eq!(exact_neg, -5.0);
}
