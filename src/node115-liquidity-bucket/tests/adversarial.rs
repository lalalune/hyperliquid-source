//! Target-grounded and adversarial boundary tests for node #115 liquidity-bucket
//! route projection (RE-014, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_liquidity_bucket::{project, Route};

#[test]
fn bypass_precedes_zero_divisor_and_leaves_previous_unchanged() {
    for bypass in [1u8, 2, 0x7f, 0x80, u8::MAX] {
        let mut prev = 42u64;
        assert_eq!(project(bypass, u64::MAX, 0, &mut prev), Route::DirectHandoff);
        assert_eq!(prev, 42);
    }
}

#[test]
fn zero_divisor_refusal_when_bypass_is_zero_preserves_state() {
    let mut prev = 17u64;
    assert_eq!(project(0, 1_000, 0, &mut prev), Route::ZeroDivisorBoundary);
    assert_eq!(prev, 17);

    let mut zero_prev = 0u64;
    assert_eq!(project(0, 0, 0, &mut zero_prev), Route::ZeroDivisorBoundary);
    assert_eq!(zero_prev, 0);
}

#[test]
fn negative_signed_raw_word_clamps_to_zero_bucket_without_advancing() {
    for raw in [i64::MIN as u64, u64::MAX, (-1_i64) as u64, 0x8000_0000_0000_0001] {
        let mut prev = 0u64;
        assert_eq!(
            project(0, raw, 1, &mut prev),
            Route::Timed { bucket: 0, active: false }
        );
        assert_eq!(prev, 0);

        let mut prev_hi = 5u64;
        assert_eq!(
            project(0, raw, 60, &mut prev_hi),
            Route::Timed { bucket: 0, active: false }
        );
        assert_eq!(prev_hi, 5);
    }
}

#[test]
fn timed_bucket_monotonic_advancement_and_equal_regression_guards() {
    let mut prev = 0u64;
    // Equal to previous (0 == 0) is inactive.
    assert_eq!(
        project(0, 59, 60, &mut prev),
        Route::Timed { bucket: 0, active: false }
    );
    assert_eq!(prev, 0);

    // Strictly greater activates and updates previous.
    assert_eq!(
        project(0, 60, 60, &mut prev),
        Route::Timed { bucket: 1, active: true }
    );
    assert_eq!(prev, 1);

    // Same bucket again is inactive.
    assert_eq!(
        project(0, 119, 60, &mut prev),
        Route::Timed { bucket: 1, active: false }
    );
    assert_eq!(prev, 1);

    // Lower bucket never regresses previous.
    assert_eq!(
        project(0, 0, 60, &mut prev),
        Route::Timed { bucket: 0, active: false }
    );
    assert_eq!(prev, 1);

    // i64::MAX boundary with divisor 1 and divisor u64::MAX.
    let mut p_max = 0u64;
    assert_eq!(
        project(0, i64::MAX as u64, 1, &mut p_max),
        Route::Timed { bucket: i64::MAX as u64, active: true }
    );
    assert_eq!(p_max, i64::MAX as u64);

    let mut p_big_div = 0u64;
    assert_eq!(
        project(0, i64::MAX as u64, u64::MAX, &mut p_big_div),
        Route::Timed { bucket: 0, active: false }
    );
    assert_eq!(p_big_div, 0);
}
