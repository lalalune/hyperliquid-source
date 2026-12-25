use evm::address_reads::vault_clock::{add_clock, advance_clock};
use std::time::Duration;

#[test]
fn signed_cap_before_clock_addition() {
    for n in [
        i64::MAX as u64 - 1,
        i64::MAX as u64,
        i64::MAX as u64 + 1,
        u64::MAX,
    ] {
        let expected = if n < i64::MAX as u64 {
            854775806
        } else {
            854775807
        };
        assert_eq!(
            advance_clock(&[0, 0], Duration::from_nanos(n)),
            ([85636, expected], 9223286400)
        );
    }
    assert_eq!(
        advance_clock(&[0, 0], Duration::MAX),
        advance_clock(&[0, 0], Duration::from_nanos(i64::MAX as u64))
    );
}

#[test]
fn leap_second_branches() {
    let leap = [86399, 1_500_000_000];
    assert_eq!(
        add_clock(&leap, 0, 499_999_999),
        ([86399, 1_999_999_999], 0)
    );
    assert_eq!(add_clock(&leap, 0, 500_000_000), ([0, 0], 86400));
    assert_eq!(add_clock(&leap, 1, 0), ([0, 500_000_000], 86400));
    assert_eq!(add_clock(&leap, -1, 1), ([86399, 500_000_001], 0));
    assert_eq!(add_clock(&leap, -1, 0), ([86399, 500_000_000], 0));
}

#[test]
fn normal_clock_against_wide_euclidean_split() {
    const DAY: i128 = 86_400_000_000_000;
    for s in [0, 1, 43200, 86399] {
        for f in [0, 1, 500_000_000, 999_999_999] {
            for delta in [
                i64::MIN,
                -86401_000_000_000,
                -1,
                0,
                1,
                86401_000_000_000,
                i64::MAX,
            ] {
                let wide = s as i128 * 1_000_000_000 + f as i128 + delta as i128;
                let r = wide.rem_euclid(DAY);
                assert_eq!(
                    add_clock(
                        &[s, f],
                        delta.div_euclid(1_000_000_000),
                        delta.rem_euclid(1_000_000_000) as i32
                    ),
                    (
                        [(r / 1_000_000_000) as u32, (r % 1_000_000_000) as u32],
                        wide.div_euclid(DAY) as i64 * 86400
                    )
                );
            }
        }
    }
}
