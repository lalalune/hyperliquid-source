//! Scalar timestamp conversion after the second 0x0802 helper in #115.
//! The three arguments are little-endian fields already loaded as integers.

/// Convert packed year/ordinal/flags, seconds of day and nanoseconds to
/// the nonnegative millisecond word at 0x38e0cdf. The callback trusts its
/// helper's fields and includes whole milliseconds beyond one second.
pub fn vault_millis(date: i32, seconds: u32, nanos: u32) -> u64 {
    let prior = i64::from(date >> 13) - 1;
    let ordinal = i64::from((date >> 4) & 511);
    let days =
        prior * 365 + prior.div_euclid(4) - prior.div_euclid(100) + prior.div_euclid(400) + ordinal
            - 719_163;
    let millis = (days * 86_400 + i64::from(seconds)) * 1000 + i64::from(nanos / 1_000_000);
    millis.max(0) as u64
}

#[cfg(test)]
mod tests {
    use super::vault_millis;

    #[test]
    fn epoch_clamps_after_adding_fraction() {
        let last = (1969 << 13) | (365 << 4);
        assert_eq!(vault_millis(last, 86399, 999_999_999), 0);
        assert_eq!(vault_millis(last, 86399, 1_001_000_000), 1);
        assert_eq!(vault_millis((1970 << 13) | 31, 1, 999_999), 1000);
        assert_eq!(vault_millis((2000 << 13) | 16, 0, 0), 946_684_800_000);
    }
}
