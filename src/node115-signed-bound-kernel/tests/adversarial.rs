// SPDX-License-Identifier: MIT
// Target-grounded boundary and adversarial tests for node #115 signed-bound-kernel
// (0x4483b14 / 0x4483b65; SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_signed_bound_kernel::{Observation, Row, observe};

#[test]
fn denominator_zero_uses_wrapping_sub_guard_without_div_by_zero() {
    // When denominator == 0, wrapping_sub(1) == u64::MAX >= opposite for all u64, so base is retained safely.
    assert_eq!(
        observe(Row {
            multiplier: 10,
            a: 777,
            b: 888,
            c: 0,
            d: 0,
            signed: 5,
        }),
        Observation::Word(777)
    );
    assert_eq!(
        observe(Row {
            multiplier: 10,
            a: 777,
            b: 888,
            c: 0,
            d: 0,
            signed: -5,
        }),
        Observation::Word(888)
    );
}

#[test]
fn i64_min_hits_diagnostic_boundary_when_product_within_limit() {
    // signed == i64::MIN -> magnitude == 1<<63. With multiplier == 0, product == 0 <= LIMIT.
    // Need denominator - 1 < opposite (i.e. denominator >= 1 && denominator <= opposite).
    assert_eq!(
        observe(Row {
            multiplier: 0,
            a: 100,
            b: 200,
            c: 50,
            d: 1,
            signed: i64::MIN,
        }),
        Observation::DiagnosticBoundary
    );
    // With multiplier == 1, product == 1<<63 > LIMIT ((1<<63)-2), so retains base BEFORE DiagnosticBoundary.
    assert_eq!(
        observe(Row {
            multiplier: 1,
            a: 100,
            b: 200,
            c: 50,
            d: 1,
            signed: i64::MIN,
        }),
        Observation::Word(200)
    );
}

#[test]
fn exact_limit_boundary_and_signed_zero_selection() {
    // signed == 0 selects the <= 0 arm: (base=b, opposite=a, denominator=c).
    // quotient = a / c = 100 / 10 = 10; remaining_denom = 10; remaining_opp = 100; candidate = 100.
    // base.max(remaining_opp.min(candidate)) = max(50, min(100, 100)) = 100.
    assert_eq!(
        observe(Row {
            multiplier: 999,
            a: 100,
            b: 50,
            c: 10,
            d: 1,
            signed: 0,
        }),
        Observation::Word(100)
    );

    // Positive signed selects (base=a, opposite=b, denominator=d).
    // d=20, b=200, signed=5, mult=3 -> product=15, quot=10, rem_d=10, rem_opp=170, cand=100 -> max(10, min(170, 100)) = 100.
    assert_eq!(
        observe(Row {
            multiplier: 3,
            a: 10,
            b: 200,
            c: 1,
            d: 20,
            signed: 5,
        }),
        Observation::Word(100)
    );

    // Remaining denominator underflow (denominator < 2 * magnitude) retains base.
    assert_eq!(
        observe(Row {
            multiplier: 1,
            a: 42,
            b: 200,
            c: 1,
            d: 9,
            signed: 5, // 2*5 = 10 > 9
        }),
        Observation::Word(42)
    );

    // Remaining opposite underflow (opposite < 2 * product) retains base.
    assert_eq!(
        observe(Row {
            multiplier: 100,
            a: 42,
            b: 199,
            c: 1,
            d: 10,
            signed: 1, // 2*100 = 200 > 199
        }),
        Observation::Word(42)
    );
}
