// SPDX-License-Identifier: MIT
// Target-grounded boundary and adversarial tests for node115-price-core
// (RE-014-price-core-115; SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_price_core::{StartBelowFloor, quote_from_rounded_word};

#[test]
fn start_below_floor_rejected_even_for_nan_or_zero_bucket() {
    assert_eq!(
        quote_from_rounded_word(f64::NAN.to_bits(), 0, 99, 100),
        Err(StartBelowFloor)
    );
    assert_eq!(
        quote_from_rounded_word(0, 10, 0, 1),
        Err(StartBelowFloor)
    );
}

#[test]
fn nonfinite_and_negative_elapsed_words_saturate_to_zero_returning_start() {
    for bits in [
        0.0_f64.to_bits(),
        (-0.0_f64).to_bits(),
        (-100.0_f64).to_bits(),
        f64::NAN.to_bits(),
        f64::INFINITY.to_bits(),
        f64::NEG_INFINITY.to_bits(),
    ] {
        assert_eq!(
            quote_from_rounded_word(bits, 100, 1_000, 200),
            Ok(1_000),
            "bits=0x{bits:016x} should saturate elapsed to 0 -> start"
        );
    }
}

#[test]
fn elapsed_at_or_above_bucket_and_2_pow_64_clamps_to_floor() {
    assert_eq!(
        quote_from_rounded_word(100.0_f64.to_bits(), 100, 1_000, 200),
        Ok(200)
    );
    assert_eq!(
        quote_from_rounded_word(18_446_744_073_709_551_616.0_f64.to_bits(), 100, 1_000, 200),
        Ok(200)
    );
    // Bucket == 0 with elapsed > 0 gives raw_factor = -inf -> clamped to 0.0 -> floor.
    assert_eq!(
        quote_from_rounded_word(1.0_f64.to_bits(), 0, 1_000, 200),
        Ok(200)
    );
    // Bucket == 0 with elapsed == 0 gives 0.0 / 0.0 = NaN -> raw_factor > 0.0 is false -> floor.
    assert_eq!(
        quote_from_rounded_word(0.0_f64.to_bits(), 0, 1_000, 200),
        Ok(200)
    );
}

#[test]
fn midpoint_decay_and_overflow_saturates_at_start() {
    // 50% elapsed across span 800 -> floor 200 + 400 = 600.
    assert_eq!(
        quote_from_rounded_word(50.0_f64.to_bits(), 100, 1_000, 200),
        Ok(600)
    );
    // start == floor always returns floor.
    assert_eq!(
        quote_from_rounded_word(10.0_f64.to_bits(), 100, u64::MAX, u64::MAX),
        Ok(u64::MAX)
    );
    // When the span rounds up to 2^64 and floor = 10, the product saturates
    // to u64::MAX; adding the floor must saturate and cap at start, not
    // fall back to the floor at zero elapsed time.
    assert_eq!(
        quote_from_rounded_word(0.0_f64.to_bits(), 100, u64::MAX, 10),
        Ok(u64::MAX)
    );
    assert_eq!(
        quote_from_rounded_word(0.0_f64.to_bits(), 100, u64::MAX - 2, 1),
        Ok(u64::MAX - 2)
    );
    // Binary64 span rounding must not push the quote above start either.
    assert_eq!(
        quote_from_rounded_word(0.0_f64.to_bits(), 100, 1_000_000_000_000_000_000, 5),
        Ok(1_000_000_000_000_000_000)
    );
}
