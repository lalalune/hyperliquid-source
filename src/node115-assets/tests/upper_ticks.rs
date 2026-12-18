use node115_assets::meta::{
    FixedTickIndex,
    native_ticks::{perp_divisor, perp_relative, spot_divisor, spot_relative},
    tick_rows::{PerpTicks, SpotTicks, TokenPrecision},
};
use std::mem::{offset_of, size_of};
use std::panic::catch_unwind;

fn spot(entries: &[[u64; 3]]) -> SpotTicks<'_> {
    let token = |size, wei| TokenPrecision {
        reserved: [0; 9],
        size,
        wei,
        rest: [0; 270],
    };
    SpotTicks {
        pairs: vec![[1, 0, 0, 0]],
        tokens: vec![token(10, 8), token(2, 1)],
        reserved: [0; 3],
        fixed: FixedTickIndex {
            entries,
            buckets: &[],
            controls: &[],
            seeds: [0; 2],
        },
    }
}

fn perp() -> PerpTicks {
    PerpTicks {
        rows: vec![[0; 32]],
        reserved: [0; 7],
        pdi: 2,
    }
}

#[test]
fn fields_used_by_upper_fdes() {
    assert_eq!(offset_of!(PerpTicks, pdi), 80);
    assert_eq!(offset_of!(SpotTicks, tokens), 24);
    assert_eq!(offset_of!(SpotTicks, fixed), 72);
    assert_eq!(size_of::<TokenPrecision>(), 344);
    assert_eq!(offset_of!(TokenPrecision, size), 72);
    assert_eq!(offset_of!(TokenPrecision, wei), 73);
}

#[test]
fn power_boundaries() {
    let mut p = perp();
    let mut s = spot(&[]);
    for exponent in 5..=19 {
        let threshold = 10u64.pow(exponent);
        for price in [threshold - 1, threshold, threshold + 1, u64::MAX] {
            let digits = (price.to_string().len() - 5) as u32;
            for precision in 0..=6 {
                p.rows[0][29] = 6 - precision;
                assert_eq!(
                    perp_divisor(&p, 20_000, price).get(),
                    10u64.pow(digits.min(precision.into()))
                );
            }
            for diff in 0..=255 {
                s.tokens[1].size = 0;
                s.tokens[0].wei = diff;
                assert_eq!(
                    spot_divisor(&s, 0, price).get(),
                    10u64.pow(digits.min(diff.into()))
                );
            }
        }
    }
}

#[test]
fn shift_before_division_and_direction() {
    let p = perp();
    let s = spot(&[]);
    // 99999.5 rounds to 100000 and changes the tick from 1 to 10.
    assert_eq!(perp_relative(&p, 20_000, true, 199_999, 0.5), 100_010);
    assert_eq!(spot_relative(&s, 0, true, 199_999, 0.5), 100_010);
    assert_eq!(spot_relative(&s, 0, false, 100_009, 0.0), 100_000);
    assert_eq!(perp_relative(&p, 20_000, false, 3, 0.5), 5);
    for diff in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        assert_eq!(spot_relative(&s, 0, false, 100_000, diff), 1);
        assert_eq!(perp_relative(&p, 20_000, true, 100_000, diff), 2);
    }
    assert_eq!(spot_relative(&s, 0, true, u64::MAX, 0.0), u64::MAX);
}

#[test]
fn fixed_precedes_token_read() {
    let mut s = spot(&[[0, 1, 0]]);
    s.tokens.clear();
    assert_eq!(spot_divisor(&s, 0, 10).get(), 1000);
    assert_eq!(spot_relative(&s, 0, true, 10, 0.0), 1000);
    assert!(catch_unwind(|| spot_divisor(&s, 1, 10)).is_err());
    s.fixed.entries = &[];
    assert!(catch_unwind(|| spot_divisor(&s, 0, 10)).is_err());
}

#[test]
fn reject_missing_perp() {
    let p = perp();
    for id in [10_000, 20_001, usize::MAX] {
        assert!(catch_unwind(|| perp_divisor(&p, id, 1)).is_err());
    }
}

#[test]
fn checked_subtraction() {
    let mut p = perp();
    p.rows[0][29] = 7;
    assert!(catch_unwind(|| perp_divisor(&p, 20_000, 0)).is_err());
    let mut s = spot(&[]);
    s.tokens[1].size = 9;
    assert!(catch_unwind(|| spot_divisor(&s, 0, 0)).is_err());
}
