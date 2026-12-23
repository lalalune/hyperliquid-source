use evm::address_reads::vault_duration::vault_duration;
use std::time::Duration;

#[test]
fn seconds_and_ties_to_even() {
    // Odd multiples of 2^-10 seconds are exact half-nanosecond ties.
    for whole in [0u64, 1, 86400, 1 << 40] {
        for k in (1..1024u32).step_by(2) {
            let twice = k * 1_953_125;
            let ns = twice / 2;
            let expected = Duration::new(whole, ns + (ns & 1));
            assert_eq!(
                vault_duration(whole as f64 + f64::from(k) / 1024.),
                expected
            );
        }
    }
    assert_eq!(vault_duration(0.9999999996), Duration::from_secs(1));
    assert_eq!(vault_duration(1.000000001), Duration::new(1, 1));
}

#[test]
fn exponent_cutoff_and_microsecond_retry() {
    let cutoff = 18446744073709551616.0_f64;
    assert_eq!(
        vault_duration(cutoff.next_down()),
        Duration::from_secs(u64::MAX - 2047)
    );
    for v in [cutoff, cutoff.next_up(), 1e300] {
        assert_eq!(vault_duration(v), Duration::from_micros(u64::MAX));
    }
    for v in [
        f64::MAX,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        -0.0,
        -0.25,
        -1e200,
        2f64.powi(-32),
    ] {
        assert_eq!(vault_duration(v), Duration::ZERO);
    }
}
