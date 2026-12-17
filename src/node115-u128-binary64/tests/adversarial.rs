//! Target-grounded and adversarial IEEE-754 round-to-nearest-even tests for
//! node #115 `binary64_bits` (SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

use node115_u128_binary64::binary64_bits;

#[test]
fn zero_exact_integers_and_u128_max_match_ieee754_binary64() {
    assert_eq!(binary64_bits(0), 0.0_f64.to_bits());
    for n in [1u128, 2, 3, (1u128 << 53) - 1, 1u128 << 53, u64::MAX as u128, u128::MAX] {
        assert_eq!(binary64_bits(n), (n as f64).to_bits(), "n={n:#x}");
    }
    // u128::MAX rounds up to 2^128 (exponent 128 + 1023 = 1151 = 0x47f, mantissa 0).
    assert_eq!(binary64_bits(u128::MAX), 0x47f0_0000_0000_0000);
}

#[test]
fn ties_to_even_and_carry_into_next_binade() {
    // At exponent 53 (discarded_bits = 1, halfway = 1):
    // 2^53 + 1 -> even LSB 0 -> rounds down to 2^53.
    assert_eq!(binary64_bits((1u128 << 53) + 1), ((1u128 << 53) as f64).to_bits());
    // 2^53 + 3 -> odd LSB 1 -> rounds up to 2^53 + 4.
    assert_eq!(binary64_bits((1u128 << 53) + 3), (((1u128 << 53) + 4) as f64).to_bits());

    // Carry out of 53-bit significand across high exponents (54..=127).
    for exp in 54u32..=127 {
        let top = ((1u128 << 53) - 1) << (exp - 52);
        let half = 1u128 << (exp - 53);
        let exact_tie = top + half;
        // Significand is all 1s (odd), so exact tie rounds up to 2^(exp+1).
        let expected_bits = ((exp as u64) + 1 + 1023) << 52;
        assert_eq!(binary64_bits(exact_tie), expected_bits, "exp={exp}");
        // One below tie stays at top significand.
        assert_eq!(binary64_bits(exact_tie - 1), ((exact_tie - 1) as f64).to_bits(), "exp={exp}");
    }
}
