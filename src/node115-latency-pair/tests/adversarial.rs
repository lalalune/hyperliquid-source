//! Target-grounded and adversarial boundary tests for node #115 signed-pair
//! numeric projections (`0x51c9a70..0x51c9cad`, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_latency_pair::{capped_pair, uncapped_pair, PairProjection};

#[test]
fn signed_pair_correction_and_zero_floor_boundaries() {
    // Negative wide with positive narrow applies (w + 1, n - 1e9) before f64 conversion.
    assert_eq!(uncapped_pair(-1, 1_000_000_000).to_bits(), 0.0_f64.to_bits());
    assert_eq!(
        uncapped_pair(-1, 1_000_000_001).to_bits(),
        (1.0_f64 / 1e9).to_bits()
    );
    assert_eq!(uncapped_pair(-1, 999_999_999).to_bits(), 0.0_f64.to_bits());

    // Non-positive results normalize to +0.0 because of the `value > 0.0` guard.
    assert_eq!(uncapped_pair(0, 0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(uncapped_pair(-1, 0).to_bits(), 0.0_f64.to_bits());
    assert_eq!(uncapped_pair(0, -1).to_bits(), 0.0_f64.to_bits());
    assert_eq!(uncapped_pair(i64::MIN, i32::MIN).to_bits(), 0.0_f64.to_bits());
    assert_eq!(uncapped_pair(i64::MIN, i32::MAX).to_bits(), 0.0_f64.to_bits());

    // RE-014 documented signed-32 CVTSI2SD counterexample: (-1, i32::MIN) -> +0.0.
    assert_eq!(uncapped_pair(-1, i32::MIN).to_bits(), 0.0_f64.to_bits());
    // (-1, i32::MAX) -> (0, 2_147_483_647 - 1_000_000_000) = 1.147483647.
    let expected = 1_147_483_647.0_f64 / 1_000_000_000.0;
    assert_eq!(uncapped_pair(-1, i32::MAX).to_bits(), expected.to_bits());
}

#[test]
fn capped_pair_preserves_saved_slot_above_and_at_60s_cap() {
    let exact_cap = capped_pair(60, 0);
    assert_eq!(
        exact_cap,
        PairProjection {
            observer_value: 60.0,
            saved_value: 60.0,
        }
    );

    let above_cap = capped_pair(120, 0);
    assert_eq!(
        above_cap,
        PairProjection {
            observer_value: 60.0,
            saved_value: 120.0,
        }
    );

    let below_cap = capped_pair(59, 999_999_999);
    assert!(below_cap.observer_value < 60.0);
    assert_eq!(
        below_cap.observer_value.to_bits(),
        below_cap.saved_value.to_bits()
    );

    let just_above = capped_pair(60, 1);
    assert_eq!(just_above.observer_value.to_bits(), 60.0_f64.to_bits());
    assert_eq!(
        just_above.saved_value.to_bits(),
        (60.0_f64 + 1.0_f64 / 1_000_000_000.0).to_bits()
    );
}

#[test]
fn extreme_i64_and_i32_pairs_stay_finite_and_monotonic() {
    let max_pos = capped_pair(i64::MAX, i32::MAX);
    assert!(max_pos.saved_value.is_finite());
    assert_eq!(max_pos.observer_value, 60.0);

    let max_neg_narrow = capped_pair(i64::MAX, i32::MIN);
    assert!(max_neg_narrow.saved_value.is_finite());
    assert_eq!(max_neg_narrow.observer_value, 60.0);

    let crossed = capped_pair(-2, i32::MAX);
    let expected = -1.0_f64 + (i32::MAX - 1_000_000_000) as f64 / 1_000_000_000.0;
    assert_eq!(crossed.saved_value.to_bits(), expected.to_bits());
    assert_eq!(crossed.observer_value.to_bits(), expected.to_bits());
}
