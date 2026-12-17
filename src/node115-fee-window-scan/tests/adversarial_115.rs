//! Node #115 boundary and adversarial tests for `node115-fee-window-scan` (Issue #3913).
#![forbid(unsafe_code)]

use node115_fee_window_scan::{Scan, scan};

#[test]
fn rejects_signaling_nans_but_accepts_quiet_nans() {
    // Positive and negative signaling NaNs must be refused (None).
    let snan_pos = 0x7ff0_0000_0000_0001u64;
    let snan_neg = 0xfff0_0000_0000_0001u64;
    assert_eq!(scan(&[1.0f64.to_bits(), snan_pos], 2), None);
    assert_eq!(scan(&[snan_neg, 1.0f64.to_bits()], 2), None);

    // Quiet NaNs are accepted; IEEE `current > previous` evaluates false for qNaN.
    let qnan_pos = 0x7ff8_0000_0000_0000u64;
    let qnan_neg = 0xfff8_0000_0000_0000u64;
    assert_eq!(
        scan(&[2.0f64.to_bits(), qnan_pos, qnan_neg, 1.0f64.to_bits()], 2),
        Some(Scan { found: false, consumed: 3, remaining: 1 })
    );
}

#[test]
fn invalid_width_empty_vs_nonempty_behavior() {
    for w in [0u64, 1] {
        assert_eq!(scan(&[], w), Some(Scan { found: false, consumed: 0, remaining: 0 }));
        assert_eq!(scan(&[0.0f64.to_bits()], w), None);
    }
    // Width larger than slice length exits without consuming any element.
    assert_eq!(
        scan(&[1.0f64.to_bits(), 2.0f64.to_bits()], 3),
        Some(Scan { found: false, consumed: 0, remaining: 2 })
    );
}

#[test]
fn signed_zero_subnormals_and_infinities() {
    // +0.0 > -0.0 is false in IEEE-754.
    assert_eq!(
        scan(&[(-0.0f64).to_bits(), 0.0f64.to_bits()], 2),
        Some(Scan { found: false, consumed: 1, remaining: 1 })
    );
    // Smallest positive subnormal > +0.0 triggers found=true.
    assert_eq!(
        scan(&[0.0f64.to_bits(), 1u64], 2),
        Some(Scan { found: true, consumed: 1, remaining: 1 })
    );
    // -inf -> +inf triggers immediately.
    assert_eq!(
        scan(&[f64::NEG_INFINITY.to_bits(), f64::INFINITY.to_bits(), 0.0f64.to_bits()], 2),
        Some(Scan { found: true, consumed: 1, remaining: 2 })
    );
}

#[test]
fn width_stops_scan_before_tail_increase() {
    // Increase occurs between index 2 and 3, but width=3 stops once remaining drops to 2.
    let bits = [5.0f64.to_bits(), 4.0f64.to_bits(), 3.0f64.to_bits(), 9.0f64.to_bits()];
    assert_eq!(
        scan(&bits, 3),
        Some(Scan { found: false, consumed: 2, remaining: 2 })
    );
    assert_eq!(
        scan(&bits, 2),
        Some(Scan { found: true, consumed: 3, remaining: 1 })
    );
}
