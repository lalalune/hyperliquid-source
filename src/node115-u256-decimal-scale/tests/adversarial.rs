// SPDX-License-Identifier: MIT
// Target-grounded boundary and adversarial tests for node115-u256-decimal-scale
// (node #115 VA 0x434f910; SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
#![forbid(unsafe_code)]

use node115_u256_decimal_scale::scale_amount;

const CAP: u64 = 0x0ccc_cccc_cccc_cccc;

#[test]
fn strict_upper_bound_at_0x0ccc_cccc_cccc_cccc() {
    let mut at_cap_minus_1 = [CAP - 1, 0, 0, 0];
    assert_eq!(scale_amount(&mut at_cap_minus_1, 0), Some(CAP - 1));

    let mut at_cap = [CAP, 0, 0, 0];
    assert_eq!(scale_amount(&mut at_cap, 0), None);
}

#[test]
fn exponent_overflow_beyond_10_pow_19_returns_none_without_mutation() {
    let orig = [123, 0, 0, 0];
    for exp in [20_i8, 25, i8::MAX, -20, -25, i8::MIN] {
        let mut limbs = orig;
        assert_eq!(scale_amount(&mut limbs, exp), None, "exp={exp}");
        assert_eq!(limbs, orig, "exp={exp} should not mutate on pow overflow");
    }
}

#[test]
fn negative_exponent_multiplies_on_copy_and_detects_256bit_carry() {
    // Success does NOT mutate input limbs.
    let mut limbs = [42, 0, 0, 0];
    assert_eq!(scale_amount(&mut limbs, -3), Some(42_000));
    assert_eq!(limbs, [42, 0, 0, 0]);

    // 256-bit carry overflow returns None and leaves input untouched.
    let high = [0, 0, 0, u64::MAX];
    let mut work = high;
    assert_eq!(scale_amount(&mut work, -1), None);
    assert_eq!(work, high);
}

#[test]
fn positive_exponent_divides_in_place_even_when_narrowing_fails() {
    // 2^64 * 10 divided by 10 -> quotient is [0, 1, 0, 0], which fails narrowing (upper limbs nonzero),
    // yet native 0x434f910 writes the quotient back into input in place.
    let mut limbs = [0, 10, 0, 0];
    assert_eq!(scale_amount(&mut limbs, 1), None);
    assert_eq!(limbs, [0, 1, 0, 0]);

    // Multi-limb exact division down into valid u64 range succeeds.
    // (10^19) * 7 = 70_000_000_000_000_000_000 = 3 * 2^64 + 14_659_767_778_871_348_224.
    let val: u128 = 7 * 10_u128.pow(19);
    let mut multi = [val as u64, (val >> 64) as u64, 0, 0];
    assert_eq!(scale_amount(&mut multi, 19), Some(7));
    assert_eq!(multi, [7, 0, 0, 0]);
}
