use core::num::NonZeroI64;
use node115_position_integer::{project, Division, Observation, Width};

#[test]
fn negative_mark_and_signed_mul_overflow_hit_mark_or_product_boundary() {
    // Any mark with sign bit set is negative when cast to i64.
    for mark_word in [i64::MIN as u64, u64::MAX, 0x8000_0000_0000_0001] {
        assert_eq!(
            project(NonZeroI64::new(1).unwrap(), mark_word, 0),
            Observation::MarkOrProductBoundary
        );
        assert_eq!(
            project(NonZeroI64::new(-1).unwrap(), mark_word, 10),
            Observation::MarkOrProductBoundary
        );
    }

    // Checked multiplication overflow for both positive and negative sizes.
    assert_eq!(
        project(NonZeroI64::new(2).unwrap(), i64::MAX as u64, 0),
        Observation::MarkOrProductBoundary
    );
    assert_eq!(
        project(NonZeroI64::new(i64::MIN).unwrap(), 2, 0),
        Observation::MarkOrProductBoundary
    );
    // Exact boundary that does NOT overflow: i64::MIN * 1 = i64::MIN, and i64::MIN * 0 = 0.
    assert_eq!(
        project(NonZeroI64::new(i64::MIN).unwrap(), 1, 0),
        Observation::Normal {
            product_word: i64::MIN as u64,
            pnl_word: 0,
            division: None,
        }
    );
}

#[test]
fn negative_entry_hits_entry_sign_boundary_while_zero_entry_short_circuits() {
    for entry_word in [i64::MIN as u64, u64::MAX, 0xffff_ffff_8000_0000] {
        assert_eq!(
            project(NonZeroI64::new(5).unwrap(), 10, entry_word),
            Observation::EntrySignBoundary
        );
        assert_eq!(
            project(NonZeroI64::new(-5).unwrap(), 10, entry_word),
            Observation::EntrySignBoundary
        );
    }

    // Zero entry returns pnl_word = 0 and division = None even for large mark*size.
    assert_eq!(
        project(NonZeroI64::new(-100).unwrap(), 25, 0),
        Observation::Normal {
            product_word: (-2500_i64) as u64,
            pnl_word: 0,
            division: None,
        }
    );
}

#[test]
fn narrow32_vs_wide64_width_boundary_at_u32_max() {
    let max32 = u64::from(u32::MAX);
    // Both entry_word and magnitude <= u32::MAX -> Narrow32.
    assert_eq!(
        project(NonZeroI64::new(max32 as i64).unwrap(), 0, max32),
        Observation::Normal {
            product_word: 0,
            pnl_word: (-(max32 as i64)) as u64,
            division: Some(Division {
                quotient: 1,
                remainder: 0,
                width: Width::Narrow32,
            }),
        }
    );

    // entry_word == u32::MAX + 1 -> Wide64 even when magnitude == 1.
    assert_eq!(
        project(NonZeroI64::new(1).unwrap(), 0, max32 + 1),
        Observation::Normal {
            product_word: 0,
            pnl_word: (-((max32 + 1) as i64)) as u64,
            division: Some(Division {
                quotient: max32 + 1,
                remainder: 0,
                width: Width::Wide64,
            }),
        }
    );

    // magnitude == u32::MAX + 1 -> Wide64 when entry_word >= magnitude.
    let mag = (max32 + 1) as i64;
    assert_eq!(
        project(NonZeroI64::new(-mag).unwrap(), 0, (max32 + 1) * 3 + 7),
        Observation::Normal {
            product_word: 0,
            pnl_word: (max32 + 1) * 3 + 7,
            division: Some(Division {
                quotient: 3,
                remainder: 7,
                width: Width::Wide64,
            }),
        }
    );
}

#[test]
fn entry_below_magnitude_suppresses_division_for_long_and_short() {
    // Long: size = 10, mark = 5 -> product = 50, entry = 9 -> pnl = 41, division = None.
    assert_eq!(
        project(NonZeroI64::new(10).unwrap(), 5, 9),
        Observation::Normal {
            product_word: 50,
            pnl_word: 41,
            division: None,
        }
    );

    // Short: size = -10, mark = 5 -> product = -50, entry = 9 -> signed_entry = -9, pnl = -41, division = None.
    assert_eq!(
        project(NonZeroI64::new(-10).unwrap(), 5, 9),
        Observation::Normal {
            product_word: (-50_i64) as u64,
            pnl_word: (-41_i64) as u64,
            division: None,
        }
    );

    // i64::MIN magnitude = 2^63 > max valid positive entry (2^63 - 1), so division is always None.
    assert_eq!(
        project(NonZeroI64::new(i64::MIN).unwrap(), 1, i64::MAX as u64),
        Observation::Normal {
            product_word: i64::MIN as u64,
            pnl_word: (-1_i64) as u64,
            division: None,
        }
    );
}
