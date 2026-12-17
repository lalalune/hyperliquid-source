//! Adversarial and #115 boundary tests for `node115-scheduled-factor`.
use node115_scheduled_factor::{factor_bits, normalize_product, observer_value};

#[test]
fn factor_table_domain_boundaries() {
    for idx in 0..79 {
        let bits = factor_bits(idx).expect("index in 0..79 must exist");
        let val = f64::from_bits(bits);
        assert!(val.is_finite() && val > 0.0, "idx {idx} factor must be positive finite");
    }
    assert_eq!(factor_bits(79), None);
    assert_eq!(factor_bits(usize::MAX), None);
    assert_eq!(observer_value(1.0f64.to_bits(), 79), None);
}

#[test]
fn normalize_product_exact_ieee754_edge_cases() {
    // Both signed zeros pass through unchanged
    assert_eq!(normalize_product(0x0000_0000_0000_0000), 0x0000_0000_0000_0000);
    assert_eq!(normalize_product(0x8000_0000_0000_0000), 0x8000_0000_0000_0000);
    // Smallest positive subnormal and largest finite positive pass through unchanged
    assert_eq!(normalize_product(0x0000_0000_0000_0001), 0x0000_0000_0000_0001);
    assert_eq!(normalize_product(f64::MAX.to_bits()), f64::MAX.to_bits());
    // Negative subnormal, negative normal, +/-inf, quiet NaN, signaling NaN -> +0.0
    for bad in [
        0x8000_0000_0000_0001u64,
        (-1.0f64).to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
        0x7ff8_0000_0000_0001u64,
        0x7ff0_0000_0000_0001u64,
        0xfff8_0000_0000_0001u64,
    ] {
        assert_eq!(normalize_product(bad), 0, "bits {bad:#018x} must normalize to +0.0");
    }
}

#[test]
fn observer_value_overflow_and_negative_clamp_to_zero() {
    // Index 0 has factor 5.0 (0x4014_0000_0000_0000): f64::MAX * 5.0 = +inf -> 0
    assert_eq!(factor_bits(0), Some(0x4014_0000_0000_0000));
    assert_eq!(observer_value(f64::MAX.to_bits(), 0), Some(0));
    assert_eq!(observer_value((-2.5f64).to_bits(), 0), Some(0));
    assert_eq!(observer_value(2.0f64.to_bits(), 0), Some(10.0f64.to_bits()));
    // Negative zero times positive factor stays negative zero
    assert_eq!(observer_value(0x8000_0000_0000_0000, 0), Some(0x8000_0000_0000_0000));
}
