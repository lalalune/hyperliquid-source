//! Node #115 boundary and adversarial tests for `node115-vault-redistribution` (Issue #3925).
#![forbid(unsafe_code)]

use node115_vault_redistribution::reweight_value;

#[test]
fn saturating_sum_and_nonpositive_denominator_clamp_to_zero() {
    // Negative sum clamps denominator to 0.0 -> returns 0.0.
    assert_eq!(reweight_value(1_000_000, -2_000_000, 0.5, false), 0.0);
    assert_eq!(reweight_value(i64::MIN, -1, 1.0, false), 0.0);
    // Positive saturation at i64::MAX remains finite and valid.
    let v = reweight_value(i64::MAX, 1_000_000, 0.5, false);
    assert!((v - 0.5).abs() < 1e-12);
}

#[test]
fn numerator_threshold_1e_minus_7_boundary() {
    // With prior_units = 1_000_000 (1.0 USD) and delta = 0, numerator == prior_weight.
    assert_eq!(reweight_value(1_000_000, 0, 9.999_999e-8, false), 0.0);
    let kept = reweight_value(1_000_000, 0, 1e-7, false);
    assert_eq!(kept, 1e-7);
}

#[test]
fn nonfinite_prior_weight_returns_zero_on_both_paths() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(reweight_value(10_000_000, 5_000_000, bad, false), 0.0);
        assert_eq!(reweight_value(10_000_000, 5_000_000, bad, true), 0.0);
    }
}

#[test]
fn selected_new_depositor_with_zero_prior_weight() {
    // Existing vault 100 USD, new depositor adds 25 USD -> weight 25 / 125 = 0.2.
    let w = reweight_value(100_000_000, 25_000_000, 0.0, true);
    assert!((w - 0.2).abs() < 1e-15);
    // Unselected depositor with 50% share dilutes to 50 / 125 = 0.4.
    let diluted = reweight_value(100_000_000, 25_000_000, 0.5, false);
    assert!((diluted - 0.4).abs() < 1e-15);
}
