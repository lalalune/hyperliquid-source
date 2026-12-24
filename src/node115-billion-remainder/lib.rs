#![no_std]

//! The bounded unsigned remainder leaf observed at node #115 `0x63bfbc0`.
//!
//! This preserves the target's reciprocal-multiply quotient calculation while
//! projecting the arithmetic used by both wait sites in the caller at 0x6367e60.

const DIVISOR: u64 = 1_000_000_000;
const RECIPROCAL: u64 = 0x0044_b82f_a09b_5a53;

/// Returns the unsigned input modulo one billion.
///
/// The calculation mirrors the target's reciprocal multiplication: it shifts
/// the input by nine, multiplies by the observed reciprocal, extracts the
/// quotient from product bits 75 and above, then subtracts the quotient times
/// one billion. The target packet proves this quotient is exact for every
/// `u64` input.
#[must_use]
pub fn remainder(value: u64) -> u64 {
    value - seconds(value) * DIVISOR
}

fn seconds(value: u64) -> u64 {
    let shifted = u128::from(value >> 9);
    let product = shifted * u128::from(RECIPROCAL);
    (product >> 75) as u64
}

/// Projects the wait choice at #115 0x6368080 and 0x63686c8.
///
/// Supply the two raw gettimeofday words and the requested interval in
/// nanoseconds. Only the original all-ones interval selects an untimed wait
/// (None). A finite interval has a 100 ms floor. Arithmetic wraps before
/// splitting the deadline into (seconds, nanoseconds), even if the resulting
/// word is all ones. This does not perform a wait or update scheduler state.
#[must_use]
pub fn wait_deadline(sec: u64, usec: u64, interval_ns: u64) -> Option<(u64, u64)> {
    if interval_ns == u64::MAX {
        return None;
    }
    let now = timeval_ns(sec, usec);
    let end = now.wrapping_add(interval_ns.max(100_000_000));
    Some((seconds(end), remainder(end)))
}

fn timeval_ns(sec: u64, usec: u64) -> u64 {
    sec.wrapping_mul(DIVISOR)
        .wrapping_add(usec.wrapping_mul(1_000))
}

/// Projects the +0xc8 counter after either wait returns at 0x6368132 or
/// 0x636876e. Each pair is (seconds, microseconds) from gettimeofday.
/// Compare the converted words as unsigned before subtracting. A backward
/// clock or a conversion crossing the word boundary contributes nothing.
#[must_use]
pub fn wait_total_ns(total: u64, before: (u64, u64), after: (u64, u64)) -> u64 {
    let start = timeval_ns(before.0, before.1);
    let end = timeval_ns(after.0, after.1);
    total.wrapping_add(end.saturating_sub(start))
}

#[cfg(test)]
mod tests {
    use super::{remainder, wait_deadline, wait_total_ns};

    #[test]
    fn elapsed_only_advances_on_unsigned_increase() {
        assert_eq!(wait_total_ns(7, (1, 0), (0, 999_999)), 7);
        assert_eq!(wait_total_ns(7, (1, 0), (1, 0)), 7);
        assert_eq!(wait_total_ns(u64::MAX, (0, 999_999), (1, 0)), 999);
        assert_eq!(wait_total_ns(7, (u64::MAX, 0), (0, 0)), 7);
        assert_eq!(
            wait_total_ns(0, (0, 0), (u64::MAX, 0)),
            0u64.wrapping_sub(1_000_000_000)
        );
    }

    #[test]
    fn floors_before_splitting_across_a_second() {
        assert_eq!(wait_deadline(7, 900_000, 99_999_999), Some((8, 0)));
        assert_eq!(wait_deadline(7, 900_000, 100_000_000), Some((8, 0)));
        assert_eq!(wait_deadline(7, 900_000, 100_000_001), Some((8, 1)));
    }

    #[test]
    fn distinguishes_sentinel_from_deadline_and_wrap() {
        assert_eq!(wait_deadline(0, 1, u64::MAX), None);
        assert_eq!(
            wait_deadline(0, 1, u64::MAX - 1_000),
            Some((18_446_744_073, 709_551_615))
        );
        assert_eq!(wait_deadline(0, 1, u64::MAX - 999), Some((0, 0)));
    }

    #[test]
    fn handles_divisor_boundaries() {
        for value in [0, 1, 999_999_998, 999_999_999, 1_000_000_000, 1_000_000_001] {
            assert_eq!(remainder(value), value % 1_000_000_000);
        }
    }

    #[test]
    fn handles_the_u64_upper_boundary() {
        for value in [u64::MAX - 2, u64::MAX - 1, u64::MAX] {
            assert_eq!(remainder(value), value % 1_000_000_000);
        }
    }

    #[test]
    fn checks_values_around_quotient_boundaries() {
        let max_q = u64::MAX / 1_000_000_000;
        for q in [0, 1, 2, 3, 127, 128, 129, max_q - 1, max_q] {
            let base = q * 1_000_000_000;
            for delta in [0, 1, 999_999_999] {
                if let Some(value) = base.checked_add(delta) {
                    assert_eq!(remainder(value), value % 1_000_000_000);
                }
            }
        }
    }

    #[test]
    fn agrees_with_integer_remainder_for_deterministic_full_width_samples() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            assert_eq!(remainder(state), state % 1_000_000_000);
        }
    }
}
